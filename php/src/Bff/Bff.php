<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\{ResponseFactoryInterface,ResponseInterface,ServerRequestInterface,StreamFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\HttpError\HttpError;
use Udibo\OAuth2\{AuthRequestRecord,ErrorCode,OAuth2Error,Scope,Secret,Text,TokenTypeHint};
use Udibo\OAuth2\Client\{Challenge,ClientHttp,DirectClient,DiscoveryCacheInterface,MemoryDiscoveryCache,TokenBundle};
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Store\{Database,ReplayStoreInterface};

/**
 * PSR-15 backend for browser applications. Mount the auth routes and optional proxy on the configured origin.
 * @example examples/bff.php
 */
final readonly class Bff implements RequestHandlerInterface
{
    private DiscoveryCacheInterface $discovery;
    private string $sessionName;
    private string $loginName;
    private int $lifetime;
    /**
     * Bind an issuer and a registered web application to the public origin. Use a separate storage namespace per client.
     * @param (\Closure(Secret):VerifiedLogout)|null $verifyLogout Optional replacement for issuer verification. Check signature, issuer, audience, event, iat and absence of nonce.
     * @param (\Closure(TokenBundle,?\stdClass):?\stdClass)|null $resolveUser Return only claims safe for the browser.
     */
    public function __construct(
        private string $origin,
        private string $issuer,
        private string $clientId,
        private ClientHttp $http,
        private ClockInterface $clock,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
        private AuthRequestStorageFactoryInterface $requests,
        private SessionStoreInterface $sessions,
        #[\SensitiveParameter]
        private ?Secret $clientSecret = null,
        private ?Scope $scope = null,
        private ?BffProxy $proxy = null,
        private bool $secure = true,
        private string $sameSite = 'Lax',
        private string $defaultReturnTo = '/',
        private bool $csrf = true,
        private string $csrfHeader = 'x-csrf',
        private int $refreshSkewSeconds = 60,
        private bool $rpInitiatedLogout = false,
        private ?ReplayStoreInterface $backchannelReplay = null,
        private int $maxLogoutBytes = 65536,
        private ?\Closure $resolveUser = null,
        ?DiscoveryCacheInterface $discovery = null,
        private ?\Psr\SimpleCache\CacheInterface $jwksCache = null,
        private \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
        private BffPaths $paths = new BffPaths(),
        private ?\Psr\Log\LoggerInterface $logger = null,
        private ?\Closure $verifyLogout = null,
    ) {
        ClientHttp::endpoint($origin);
        ClientHttp::endpoint($issuer);
        if (str_contains($origin, '?') || parse_url($origin, PHP_URL_PATH) !== null || str_contains($issuer, '?') || $clientId === '' || $clientSecret?->expose() === '' || !self::safe($defaultReturnTo) || $refreshSkewSeconds < 0 || $maxLogoutBytes < 1 || $maxLogoutBytes > 2147483647 || !in_array($sameSite, ['Lax','Strict','None'], true) || (!$secure && $sameSite === 'None') || preg_match('/^x-[a-zA-Z0-9_-]+$/iD', $csrfHeader) !== 1) {
            throw new \InvalidArgumentException('Invalid BFF configuration');
        }
        if ($verifyLogout !== null && $backchannelReplay === null) {
            throw new \InvalidArgumentException('Supply replay storage with the logout verifier');
        }
        if ($backchannelReplay !== null && !$sessions instanceof BackchannelLogoutStoreInterface) {
            throw new \InvalidArgumentException('Back-channel logout requires server-side session storage');
        }
        $this->lifetime = $sessions instanceof BoundedSessionStoreInterface ? $sessions->maxAgeSeconds() : SessionStoreInterface::DEFAULT_MAX_AGE_SECONDS;
        if ($this->lifetime <= 0 || $this->lifetime > 34560000) {
            throw new \InvalidArgumentException('Invalid browser session lifetime');
        }
        $this->discovery = $discovery ?? new MemoryDiscoveryCache($clock);
        $prefix = $secure ? '__Host-' : '';
        $this->sessionName = $prefix . 'oauth2_session';
        $this->loginName = $prefix . 'oauth2_login_state';
    }
    private function client(BrowserRequestsInterface $pending): DirectClient
    {
        return new DirectClient($this->http, $this->clock, $pending, $this->issuer, $this->clientId, $this->origin . $this->paths->callback, $this->clientSecret, cache: $this->discovery, engine: $this->engine, jwksCache: $this->jwksCache, logger: $this->logger);
    }
    private static function safe(string $path): bool
    {
        return strlen($path) <= 2048 && str_starts_with($path, '/') && !str_starts_with($path, '//') && !str_starts_with($path, '/\\') && preg_match('/[\x00-\x1f\x7f]/', $path) === 0;
    }
    /** @return array<array-key,string> */
    private static function fields(#[\SensitiveParameter] string $raw): array
    {
        $fields = [];
        foreach (Text::form($raw) as [$key,$value]) {
            if (isset($fields[$key])) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $fields[$key] = $value;
        }
        return $fields;
    }
    private function destination(ServerRequestInterface $request): string
    {
        $value = self::fields($request->getUri()->getQuery())['return_to'] ?? '';
        return self::safe($value) ? $value : $this->defaultReturnTo;
    }
    private function cookie(#[\SensitiveParameter] ServerRequestInterface $request, string $name): string
    {
        $cookie = null;
        foreach ($request->getHeader('Cookie') as $header) {
            foreach (explode(';', $header) as $item) {
                [$key,$value] = explode('=', trim($item), 2) + [1 => ''];
                if ($key === $name) {
                    if ($cookie !== null) {
                        throw new OAuth2Error(ErrorCode::InvalidRequest);
                    }
                    $cookie = $value;
                }
            }
        }
        return $cookie ?? '';
    }
    private function set(ResponseInterface $response, string $name, #[\SensitiveParameter] ?Secret $value, int $age = 0): ResponseInterface
    {
        $raw = $value?->expose() ?? '';
        if (preg_match('/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/D', $raw) !== 1) {
            throw new \UnexpectedValueException('Invalid cookie value');
        }
        $same = $name === $this->loginName ? 'Lax' : $this->sameSite;
        return $response->withAddedHeader('Set-Cookie', $name . '=' . $raw . '; Path=/; HttpOnly' . ($this->secure ? '; Secure' : '') . '; SameSite=' . $same . '; Max-Age=' . ($value === null ? 0 : $age));
    }
    private function redirect(#[\SensitiveParameter] string $url, int $status = 302): ResponseInterface
    {
        return $this->responses->createResponse($status)->withHeader('Location', $url)->withHeader('Cache-Control', 'no-store')->withHeader('Referrer-Policy', 'no-referrer');
    }
    private function problem(int $status, string $code): ResponseInterface
    {
        return (new HttpError($status, extensions: ['error' => $code], expose: true))->toResponse($this->responses, $this->streams)->withHeader('Cache-Control', 'no-store');
    }
    private function sameOrigin(ServerRequestInterface $request): bool
    {
        $site = $request->getHeaderLine('Sec-Fetch-Site');
        if ($site !== '') {
            return in_array($site, ['same-origin','none'], true);
        }
        if ($request->hasHeader('Origin')) {
            return $request->getHeaderLine('Origin') === $this->origin;
        }
        return str_starts_with($request->getHeaderLine('Referer'), $this->origin . '/');
    }
    /** Serve the configured routes. Unknown paths receive 404. */
    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        try {
            return $this->dispatch($request);
        } catch (SessionUnavailable) {
            return $this->problem(401, 'invalid_token');
        } catch (\Throwable $error) {
            return $this->failure($error);
        }
    }
    private function warn(string $message): void
    {
        try {
            $this->logger?->warning($message);
        } catch (\Throwable) {
            // Logging failures must not interrupt sign-out or credential rotation.
        }
    }
    private function failure(#[\SensitiveParameter] \Throwable $error): ResponseInterface
    {
        $local = OAuth2Error::atBoundary($error);
        if ($local->status >= 500) {
            $this->warn('BFF request failed');
        }
        return $local->toResponse($this->responses, $this->streams)->withHeader('Cache-Control', 'no-store');
    }
    private function dispatch(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        $method = $request->getMethod();
        $routes = $this->paths;
        $pending = $this->requests->forRequest($this->cookie($request, $this->loginName));
        $client = $this->client($pending);
        if ($path === $routes->backchannel && $method === 'POST' && $this->backchannelReplay !== null) {
            return $this->backchannel($request, $client);
        }
        $cookie = $this->cookie($request, $this->sessionName);
        if ($method === 'GET' && $path === $routes->login) {
            $return = $this->destination($request);
            $login = $client->login($this->scope);
            $state = $login->state->expose();
            $saved = $pending->get($state) ?? throw new \RuntimeException('Missing pending request');
            $pending->set($state, new AuthRequestRecord($saved->codeVerifier, $saved->createdAt, $return, $saved->scope, replacesSession: $this->sessions instanceof EncryptedCookieSessionStore || $cookie === '' || $cookie === Secret::PLACEHOLDER ? null : new Secret($cookie)));
            return $this->set($this->redirect($login->url->expose()), $this->loginName, $pending->cookie(), 600);
        }
        if ($method === 'GET' && $path === $routes->callback) {
            $response = $this->callback($request, $client, $pending, $cookie);
            return $this->set($response, $this->loginName, $pending->cookie(), 600);
        }
        $logout = $path === $routes->logout && in_array($method, ['GET','POST'], true);
        $check = $path === $routes->session && $method === 'GET';
        $proxy = $this->proxy;
        if (!$logout && !$check && ($proxy === null || !$proxy->matches($path))) {
            return $this->problem(404, 'not_found');
        }
        if ($this->csrf && ($logout && $method === 'GET' ? !$this->sameOrigin($request) : $cookie !== '' && trim($request->getHeaderLine($this->csrfHeader)) === '')) {
            return $this->problem(403, 'csrf_validation_failed');
        }
        $session = $cookie === '' || $cookie === Secret::PLACEHOLDER ? null : $this->sessions->read($cookie);
        if ($session !== null && ($session->issuer !== $this->issuer || $this->remaining($session) <= 0)) {
            $session = null;
        }
        if ($logout) {
            return $this->logout($client, $request, $cookie, $session);
        }
        return $this->authenticated($client, $request, $cookie, $session, $check ? null : $proxy);
    }
    private function remaining(SessionData $data): int
    {
        return $this->lifetime - intdiv(Database::ms($this->clock->now()) - Database::ms($data->createdAt), 1000);
    }
    private function callback(#[\SensitiveParameter] ServerRequestInterface $request, DirectClient $client, BrowserRequestsInterface $pending, #[\SensitiveParameter] string $cookie): ResponseInterface
    {
        $query = $request->getUri()->getQuery();
        $fields = self::fields($query);
        $saved = $pending->get($fields['state'] ?? '');
        if ($saved === null) {
            return $this->problem(400, 'invalid_request');
        }
        try {
            $tokens = $client->callback($this->origin . $this->paths->callback . '?' . $query);
        } catch (OAuth2Error $error) {
            $code = $error->error->value;
            if (isset($fields['error']) && !in_array($fields['error'], ['invalid_request','unauthorized_client','access_denied','unsupported_response_type','invalid_scope','server_error','temporarily_unavailable','interaction_required','login_required','account_selection_required','consent_required','request_not_supported','request_uri_not_supported','invalid_target'], true)) {
                $code = 'invalid_request';
            }
            return $this->problem(400, $code);
        } catch (\UnexpectedValueException|\InvalidArgumentException) {
            return $this->problem(400, 'invalid_request');
        }
        $claims = null;
        if ($tokens->idToken !== null) {
            $claims = json_decode(Jwk::decode(explode('.', $tokens->idToken->expose())[1]), flags: JSON_THROW_ON_ERROR);
            if (!$claims instanceof \stdClass) {
                return $this->problem(400, 'invalid_request');
            }
        }
        $user = $this->resolveUser === null ? $claims : ($this->resolveUser)($tokens, $claims);
        $time = $this->clock->now();
        $destination = $saved->returnTo ?? '';
        $session = new SessionData($tokens, $time, $time, $user, $this->issuer);
        foreach ([$cookie,$saved->replacesSession?->expose()] as $prior) {
            if ($prior !== null && $prior !== '' && $prior !== Secret::PLACEHOLDER) {
                $this->sessions->destroy($prior);
            }
        }
        $value = $this->sessions->create($session);
        return $this->set($this->redirect($this->origin . (self::safe($destination) ? $destination : $this->defaultReturnTo)), $this->sessionName, $value, $this->lifetime);
    }
    private function logout(DirectClient $client, #[\SensitiveParameter] ServerRequestInterface $request, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] ?SessionData $session): ResponseInterface
    {
        $url = $this->origin . $this->destination($request);
        if ($session !== null) {
            $this->sessions->destroy($cookie);
            if ($session->tokens->refreshToken !== null) {
                try {
                    $client->revoke($session->tokens->refreshToken, TokenTypeHint::RefreshToken);
                } catch (\Throwable) {
                    $this->warn('Refresh token revocation failed during sign-out');
                }
            }
            if ($this->rpInitiatedLogout) {
                $url = $client->endSession($session->tokens->idToken, $url, true)->url?->expose() ?? $url;
            }
        }
        return $this->set($this->set($this->redirect($url, $request->getMethod() === 'POST' ? 303 : 302), $this->sessionName, null), $this->loginName, null);
    }
    private function backchannel(#[\SensitiveParameter] ServerRequestInterface $request, DirectClient $client): ResponseInterface
    {
        $storage = $this->sessions;
        if (!$storage instanceof BackchannelLogoutStoreInterface || strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'))[0])) !== 'application/x-www-form-urlencoded') {
            return $this->problem(400, 'invalid_request');
        }
        $body = $request->getBody();
        $raw = '';
        while (true) {
            $chunk = $body->read(min(8192, $this->maxLogoutBytes + 1 - strlen($raw)));
            if ($chunk === '' && $body->eof()) {
                break;
            }
            if ($chunk === '' || strlen($raw) + strlen($chunk) > $this->maxLogoutBytes) {
                return $this->problem(400, 'invalid_request');
            }
            $raw .= $chunk;
        }
        $token = self::fields($raw)['logout_token'] ?? '';
        if ($token === '' || $token === Secret::PLACEHOLDER) {
            return $this->problem(400, 'invalid_request');
        }
        try {
            if ($this->verifyLogout === null) {
                $subject = $client->verifyLogoutToken(new Secret($token), $this->backchannelReplay);
            } else {
                $verified = ($this->verifyLogout)(new Secret($token));
                $key = hash('sha256', json_encode(['oidc-logout',$this->issuer,$this->clientId,$verified->jti->expose()], JSON_THROW_ON_ERROR));
                if ($verified->expiresAt <= $this->clock->now() || $this->backchannelReplay?->spend($key, $verified->expiresAt->modify('+120 seconds')) !== true) {
                    return $this->problem(400, 'invalid_request');
                }
                $subject = $verified->subject;
            }
        } catch (\Throwable) {
            return $this->problem(400, 'invalid_request');
        }
        $storage->destroyByLogout($subject);
        return $this->responses->createResponse(200)->withHeader('Cache-Control', 'no-store');
    }

    private function expires(SessionData $session): ?int
    {
        $expires = $session->tokens->accessTokenExpiresAt;
        return $expires === null ? null : (int) floor((Database::ms($expires) - Database::ms($this->clock->now())) / 1000);
    }
    /** @return array{SessionData,Secret} */
    private function renew(DirectClient $client, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $prior): array
    {
        $run = function (?RefreshLeaseInterface $lease) use ($client, $cookie, $prior): array {
            $active = $this->sessions->read($cookie) ?? throw new SessionUnavailable();
            if ($active->issuer !== $this->issuer || $this->remaining($active) <= 0) {
                throw new SessionUnavailable();
            }
            if (!$active->tokens->accessToken->matches($prior->tokens->accessToken->expose())) {
                return [$active,new Secret($cookie)];
            }
            $refresh = $active->tokens->refreshToken ?? throw new SessionUnavailable();
            try {
                $tokens = $client->refresh($active->tokens);
            } catch (OAuth2Error $error) {
                if ($error->error !== ErrorCode::InvalidGrant) {
                    throw $error;
                }
                if ($lease !== null) {
                    $lease->destroy($refresh->expose());
                } else {
                    $this->sessions->destroy($cookie);
                }
                throw new SessionUnavailable();
            }
            $session = new SessionData($tokens, $active->createdAt, $this->clock->now(), $active->user, $this->issuer);
            return [$session,$lease === null ? $this->sessions->update($cookie, $session) : $lease->update($session)];
        };
        return $this->sessions instanceof RefreshLockStoreInterface ? $this->sessions->withRefreshLock($cookie, $run) : $run(null);
    }
    private function authenticated(DirectClient $client, #[\SensitiveParameter] ServerRequestInterface $request, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] ?SessionData $session, ?BffProxy $proxy): ResponseInterface
    {
        $changed = null;
        try {
            if ($session !== null) {
                $seconds = $this->expires($session);
                if ($seconds !== null && $seconds <= $this->refreshSkewSeconds && $session->tokens->refreshToken !== null) {
                    [$session,$changed] = $this->renew($client, $cookie, $session);
                } elseif ($seconds !== null && $seconds <= 0) {
                    $session = null;
                }
            }
            if ($proxy !== null) {
                if ($session === null) {
                    return $this->problem(401, 'invalid_token');
                }
                $response = $proxy->send($request, $session->tokens->accessToken, $this->csrfHeader);
                if ($response->getStatusCode() === 401 && $session->tokens->refreshToken !== null && Challenge::contains($response->getHeaderLine('WWW-Authenticate'), 'Bearer', 'invalid_token')) {
                    $body = $request->getBody();
                    if ($body->isSeekable() || $body->getSize() === 0) {
                        if ($body->isSeekable()) {
                            $body->rewind();
                        }
                        [$session,$changed] = $this->renew($client, $changed?->expose() ?? $cookie, $session);
                        $response = $proxy->send($request, $session->tokens->accessToken, $this->csrfHeader);
                    }
                }
            } else {
                $data = ['isAuthenticated' => $session !== null,'user' => $session?->user];
                if ($session !== null && ($seconds = $this->expires($session)) !== null) {
                    $data['sessionExpiresIn'] = max(0, $seconds);
                }
                $response = $this->responses->createResponse(200)->withHeader('Content-Type', 'application/json')->withHeader('Cache-Control', 'no-store')->withBody($this->streams->createStream(json_encode($data, JSON_THROW_ON_ERROR)));
            }
        } catch (SessionUnavailable) {
            return $this->set($this->problem(401, 'invalid_token'), $this->sessionName, null);
        } catch (\Throwable $failure) {
            $response = $this->failure($failure);
        }
        return $changed !== null && $session !== null ? $this->set($response, $this->sessionName, $changed, max(0, $this->remaining($session))) : $response;
    }
}
