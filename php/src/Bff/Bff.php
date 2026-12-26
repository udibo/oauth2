<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Psr\Http\Message\{ResponseFactoryInterface,ResponseInterface,ServerRequestInterface,StreamFactoryInterface};
use Psr\Http\Server\{MiddlewareInterface, RequestHandlerInterface};
use Udibo\OAuth2\Resource\{AuthenticatedContext,RequestAuthority,ResourceServer};
use Udibo\HttpError\HttpError;
use Udibo\OAuth2\{AuthRequestRecord,ErrorCode,OAuth2Error,Scope,Secret,Text,TokenTypeHint};
use Udibo\OAuth2\Client\{Challenge,ClientHttp,DirectClient,DiscoveryCacheInterface,MemoryDiscoveryCache,SessionState,TokenBundle};
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Store\{Database,ReplayStoreInterface};

/**
 * PSR-15 backend for browser applications. Mount the auth routes and optional proxy on the configured origin.
 * @example examples/bff.php
 */
final readonly class Bff implements RequestHandlerInterface
{
    use RequestAuthority;

    /** @var non-empty-list<string> */
    private array $idTokenAlgorithms;

    private const SESSION_COOKIE = 'oauth2_session';
    private const LOGIN_COOKIE = 'oauth2_login_state';
    private const RECORDED_SESSION = '.s~';
    private const MAX_RECORDED_SESSION_ID_LENGTH = 512;
    private const MAX_LOGIN_COOKIE_BYTES = 4000;
    private DiscoveryCacheInterface $discovery;
    private \Udibo\OAuth2\Client\IdTokenKeyMemo $keyMemo;
    private string $sessionName;
    private string $loginName;
    private int $lifetime;
    private LoginParameters $loginParameters;
    /**
     * Bind an issuer and a registered web application to the public origin. Use a separate storage namespace per client.
     * @param list<string> $idTokenAlgorithms Local allowlist for ID and logout tokens, intersected with discovery metadata.
     * @param array<string,string> $extraParams Fixed authorization parameters. Use a single source for scope and max_age.
     * @param list<string> $forwardedParams Exact login query names the browser may choose. A nonempty
     * forwarded scope replaces the default. Forwarding scope with a pinned max_age requires an ID token.
     * Never include max_age or acr_values.
     * @param int|null $maxAgeSeconds Pin max_age at login. Null omits it. Zero requires authentication
     * during the ten-minute login window. Allow 60 seconds of clock skew in either direction.
     * @param (\Closure(ServerRequestInterface,BffCallbackError):ResponseInterface)|null $onCallbackError Render a refusal. Treat every request field as untrusted.
     * @param \Psr\SimpleCache\CacheInterface|null $jwksCache Issuer key cache shared by every worker. Required with
     *     backchannelReplay unless verifyLogout is set: without it each PHP-FPM request starts empty, so every
     *     unauthenticated logout POST would fetch the issuer's key set.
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
        ?Scope $scope = null,
        private ?BffProxy $proxy = null,
        private bool $secure = true,
        private string $sameSite = 'Lax',
        private string $defaultReturnTo = '/',
        private bool $csrf = true,
        private string $csrfHeader = 'x-csrf',
        private int $refreshSkewSeconds = 30,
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
        ?int $maxAgeSeconds = null,
        private ?\Closure $onCallbackError = null,
        array $extraParams = [],
        array $forwardedParams = [],
        array $idTokenAlgorithms = ['RS256','ES256'],
    ) {
        $this->idTokenAlgorithms = \Udibo\OAuth2\Client\IdTokenVerifier::algorithms($idTokenAlgorithms);
        ClientHttp::endpoint($origin);
        ClientHttp::endpoint($issuer);
        if (str_contains($origin, '?') || parse_url($origin, PHP_URL_PATH) !== null || str_contains($issuer, '?') || $clientId === '' || $clientSecret?->expose() === '' || !self::safe($defaultReturnTo) || $refreshSkewSeconds < 0 || $maxLogoutBytes < 1 || $maxLogoutBytes > 2147483647 || !in_array($sameSite, ['Lax','Strict','None'], true) || (!$secure && $sameSite === 'None') || preg_match('/^x-[a-zA-Z0-9_-]+$/iD', $csrfHeader) !== 1) {
            throw new \InvalidArgumentException('Invalid BFF configuration');
        }
        if ($maxAgeSeconds !== null && ($maxAgeSeconds < 0 || $maxAgeSeconds > 9007199254740991)) {
            throw new \InvalidArgumentException('Invalid max_age');
        }
        $this->loginParameters = new LoginParameters($scope, $maxAgeSeconds, $extraParams, $forwardedParams);
        if ($verifyLogout !== null && $backchannelReplay === null) {
            throw new \InvalidArgumentException('Supply replay storage with the logout verifier');
        }
        if ($backchannelReplay !== null && !$sessions instanceof BackchannelLogoutStoreInterface) {
            throw new \InvalidArgumentException('Back-channel logout requires server-side session storage');
        }
        if ($backchannelReplay !== null && $verifyLogout === null && $jwksCache === null) {
            throw new \InvalidArgumentException('Back-channel logout needs a jwksCache shared by all workers');
        }
        $this->lifetime = $sessions instanceof BoundedSessionStoreInterface ? $sessions->maxAgeSeconds() : SessionStoreInterface::DEFAULT_MAX_AGE_SECONDS;
        if ($this->lifetime <= 0 || $this->lifetime > 34560000) {
            throw new \InvalidArgumentException('Invalid browser session lifetime');
        }
        $this->discovery = $discovery ?? new MemoryDiscoveryCache($clock);
        $this->keyMemo = new \Udibo\OAuth2\Client\IdTokenKeyMemo();
        $prefix = $secure ? '__Host-' : '';
        $this->sessionName = $prefix . self::SESSION_COOKIE;
        $this->loginName = $prefix . self::LOGIN_COOKIE;
    }
    private function client(BrowserRequestsInterface $pending): DirectClient
    {
        return new DirectClient($this->http, $this->clock, $pending, $this->issuer, $this->clientId, $this->origin . $this->paths->callback, $this->clientSecret, cache: $this->discovery, engine: $this->engine, jwksCache: $this->jwksCache, logger: $this->logger, idTokenAlgorithms: $this->idTokenAlgorithms, idTokenKeyMemo: $this->keyMemo);
    }
    private static function safe(string $path): bool
    {
        return \Udibo\OAuth2\ReturnTo::safe($path, '') !== '';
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
            $value = CookieHeader::read($header, $name);
            if ($value !== null) {
                if ($cookie !== null) {
                    throw new OAuth2Error(ErrorCode::InvalidRequest);
                }
                $cookie = $value;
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
    private static function recordable(#[\SensitiveParameter] string $session): ?Secret
    {
        return $session === '' || $session === Secret::PLACEHOLDER || strlen($session) > self::MAX_RECORDED_SESSION_ID_LENGTH ? null : new Secret($session);
    }
    /**
     * Split the login-state cookie. The browser keeps a Strict session cookie off the cross-site callback, so while
     * other sign-ins are pending this cookie names the session the last callback opened, for the next one to replace.
     * @return array{string,?Secret}
     */
    private static function loginState(#[\SensitiveParameter] string $cookie): array
    {
        $at = strrpos($cookie, self::RECORDED_SESSION);
        if ($at === false) {
            return [$cookie, null];
        }
        try {
            return [substr($cookie, 0, $at), self::recordable(Jwk::decode(substr($cookie, $at + strlen(self::RECORDED_SESSION))))];
        } catch (\InvalidArgumentException) {
            return [$cookie, null];
        }
    }
    /** Send a session's new cookie value, and move the login-state cookie's record of that session to it. */
    private function replaceCookie(#[\SensitiveParameter] ServerRequestInterface $request, ResponseInterface $response, #[\SensitiveParameter] string $old, #[\SensitiveParameter] Secret $new, int $age): ResponseInterface
    {
        $response = $this->set($response, $this->sessionName, $new, $age);
        try {
            [$state,$recorded] = self::loginState($this->cookie($request, $this->loginName));
        } catch (OAuth2Error) {
            return $response;
        }
        if ($state === '' || $state === Secret::PLACEHOLDER || preg_match('/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+$/D', $state) !== 1) {
            return $response;
        }
        return $recorded === null || !$recorded->matches($old) || $new->matches($old) ? $response : $this->setLoginState($response, new Secret($state), self::recordable($new->expose()));
    }
    private function setLoginState(ResponseInterface $response, #[\SensitiveParameter] ?Secret $pending, #[\SensitiveParameter] ?Secret $recorded): ResponseInterface
    {
        if ($pending !== null && $recorded !== null) {
            $value = $pending->expose() . self::RECORDED_SESSION . Jwk::encode($recorded->expose());
            $pending = strlen($value) > self::MAX_LOGIN_COOKIE_BYTES ? $pending : new Secret($value);
        }
        return $this->set($response, $this->loginName, $pending, 600);
    }
    private function redirect(#[\SensitiveParameter] string $url, int $status = 302): ResponseInterface
    {
        return $this->responses->createResponse($status)->withHeader('Location', $url)->withHeader('Cache-Control', 'no-store')->withHeader('Referrer-Policy', 'no-referrer');
    }
    private function problem(int $status, string $code, bool $needsHeader = false): ResponseInterface
    {
        $extensions = ['error' => $code];
        if ($needsHeader) {
            $extensions['error_description'] = "Send the {$this->csrfHeader} header. See https://www.udibo.com/docs/oauth2/php/guides/add-sign-in";
        }
        return (new HttpError($status, extensions: $extensions, expose: true))->toResponse($this->responses, $this->streams)->withHeader('Cache-Control', 'no-store');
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
    /**
     * Supply a session bearer token to trusted downstream middleware.
     * An inbound bearer takes precedence. This does not authenticate a route.
     */
    public function attachToken(): MiddlewareInterface
    {
        return $this->middleware(null, null);
    }

    /**
     * Authenticate a local API with a bearer token or a browser session.
     * The handler receives AuthenticatedContext on the original request.
     * @param ResourceServer<*,*> $resources Verifier for this API.
     * @example examples/app-with-own-auth/serve.php
     */
    public function protect(ResourceServer $resources, ?Scope $requiredScope = null): MiddlewareInterface
    {
        return $this->middleware($resources, $requiredScope);
    }

    /** @param ResourceServer<*,*>|null $resources */
    private function middleware(?ResourceServer $resources, ?Scope $required): MiddlewareInterface
    {
        return new class (function (#[\SensitiveParameter] ServerRequestInterface $request, RequestHandlerInterface $next) use ($resources, $required): ResponseInterface {
            if ($resources !== null) {
                try {
                    $this->checkAuthority($request);
                } catch (OAuth2Error $error) {
                    return $resources->refuse($error);
                }
            }
            $auth = $request;
            $bearer = preg_match('/^Bearer\s+\S/i', $request->getHeaderLine('Authorization')) === 1;
            $session = null;
            $changed = null;
            $cookie = '';
            $clear = false;
            if (!$bearer) {
                try {
                    $cookie = $this->cookie($request, $this->sessionName);
                    if ($this->csrf && $cookie !== '' && trim($request->getHeaderLine($this->csrfHeader)) === '') {
                        return $this->problem(403, 'csrf_validation_failed', true);
                    }
                    $session = $this->session($cookie);
                    if ($session !== null) {
                        $client = $this->client($this->requests->forRequest(''));
                        [$session,$changed] = $this->active($client, $cookie, $session);
                    }
                    if ($session !== null) {
                        $auth = $request->withHeader('Authorization', 'Bearer ' . $session->tokens->accessToken->expose());
                    }
                } catch (SessionUnavailable) {
                    $clear = true;
                    $session = null;
                } catch (\Throwable $error) {
                    return $this->failure($error);
                }
            }
            if ($resources === null) {
                $response = $next->handle($auth);
            } else {
                try {
                    if (!$bearer && $session === null) {
                        throw new OAuth2Error(ErrorCode::AccessDenied, 'authentication required');
                    }
                    $context = $resources->authenticate($auth);
                    if ($required !== null) {
                        $resources->assertScope($context->token->scope, $required);
                    }
                } catch (\Throwable $failure) {
                    $context = $resources->refuse($failure);
                }
                if ($context instanceof ResponseInterface) {
                    $response = $context;
                } else {
                    $response = $next->handle($request->withAttribute(AuthenticatedContext::class, $context));
                }
            }
            if ($clear) {
                return $this->set($response, $this->sessionName, null);
            }
            return $session !== null && $changed !== null
                ? $this->replaceCookie($request, $response, $cookie, $changed, max(0, $this->remaining($session)))
                : $response;
        }) implements MiddlewareInterface {
            /** @param \Closure(ServerRequestInterface,RequestHandlerInterface):ResponseInterface $run */
            public function __construct(private readonly \Closure $run) {}

            /** Run the configured authentication step before the downstream handler. */
            public function process(#[\SensitiveParameter] ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
            {
                return ($this->run)($request, $handler);
            }
        };
    }

    /**
     * Read the browser sign-in state for server-rendered pages without refreshing tokens.
     * Keep the rendered page private and vary it by Cookie. Use protect() to authorize requests.
     */
    public function readSession(#[\SensitiveParameter] ServerRequestInterface $request): SessionState
    {
        return $this->state($this->session($this->cookie($request, $this->sessionName)));
    }

    private function state(?SessionData $session): SessionState
    {
        return $session === null ? SessionState::signedOut() : SessionState::signedIn($session->user, $this->expires($session), $this->paths->logout);
    }

    /** @phpstan-impure A concurrent worker can replace or remove the session between reads. */
    private function session(#[\SensitiveParameter] string $cookie): ?SessionData
    {
        $session = $cookie === '' || $cookie === Secret::PLACEHOLDER ? null : $this->sessions->read($cookie);
        if ($session !== null && ($session->issuer !== $this->issuer || $this->remaining($session) <= 0)) {
            $session = null;
        }
        return $session;
    }

    /** @return array{?SessionData,?Secret} */
    private function active(DirectClient $client, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] ?SessionData $session): array
    {
        if ($session !== null) {
            $expiry = $session->tokens->accessTokenExpiresAt;
            $milliseconds = $expiry === null ? null : Database::ms($expiry) - Database::ms($this->clock->now());
            if ($milliseconds !== null && $milliseconds < $this->refreshSkewSeconds * 1000 && $session->tokens->refreshToken !== null) {
                return $this->renew($client, $cookie, $session);
            } elseif ($milliseconds !== null && $milliseconds <= 0) {
                $session = null;
            }
        }
        return [$session,null];
    }

    /** Serve the configured routes. Unknown paths receive 404. */
    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        try {
            $this->checkHostSpelling($request);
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
        if ($error instanceof RefreshUnavailable) {
            return $this->responses->createResponse(502)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Cache-Control', 'no-store')
                ->withBody($this->streams->createStream('{"error":"temporarily_unavailable","error_description":"token refresh temporarily unavailable"}'));
        }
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
        [$state,$recorded] = self::loginState($this->cookie($request, $this->loginName));
        $pending = $this->requests->forRequest($state);
        $client = $this->client($pending);
        if ($path === $routes->backchannel && $method === 'POST' && $this->backchannelReplay !== null) {
            return $this->backchannel($request, $client);
        }
        $cookie = $this->cookie($request, $this->sessionName);
        if ($method === 'GET' && $path === $routes->login) {
            $query = self::fields($request->getUri()->getQuery());
            $return = $query['return_to'] ?? '';
            $return = self::safe($return) ? $return : $this->defaultReturnTo;
            [$scope,$extra] = $this->loginParameters->resolve($query);
            $login = $client->login($scope, $extra);
            $state = $login->state->expose();
            $saved = $pending->get($state) ?? throw new \RuntimeException('Missing pending request');
            $limit = $this->loginParameters->maxAge;
            if (is_int($saved->maxAge)) {
                $limit = min($limit ?? PHP_INT_MAX, $saved->maxAge);
            }
            $pending->set($state, new AuthRequestRecord($saved->codeVerifier, $saved->createdAt, $return, $saved->scope, maxAge: $limit, scopeForwarded: $this->loginParameters->scopeForwarded, replacesSession: $this->sessions instanceof EncryptedCookieSessionStore ? null : self::recordable($cookie)));
            return $this->setLoginState($this->redirect($login->url->expose()), $pending->cookie(), $recorded);
        }
        if ($method === 'GET' && $path === $routes->callback) {
            try {
                $response = $this->callback($request, $client, $pending, $cookie, $recorded);
            } catch (SessionCookieTooLarge) {
                $this->warn('BFF session exceeded the cookie size limit');
                $response = new BffCallbackError(ErrorCode::ServerError, 'the session is too large for a cookie');
            } catch (\Throwable) {
                $this->warn('BFF callback failed');
                $response = new BffCallbackError(ErrorCode::InvalidGrant, 'could not complete the sign-in');
            }
            if ($response instanceof BffCallbackError) {
                $response = $this->onCallbackError === null
                    ? $this->problem(400, $response->error->value)
                    : ($this->onCallbackError)($request, $response)->withHeader('Cache-Control', 'no-store');
            }
            return $this->setLoginState($response, $pending->cookie(), $recorded);
        }
        $logout = $path === $routes->logout && in_array($method, ['GET','POST'], true);
        $check = $path === $routes->session && $method === 'GET';
        $proxy = $this->proxy;
        if (!$logout && !$check && ($proxy === null || !$proxy->matches($path))) {
            return $this->problem(404, 'not_found');
        }
        if ($this->csrf && ($logout && $method === 'GET' ? !$this->sameOrigin($request) : $cookie !== '' && trim($request->getHeaderLine($this->csrfHeader)) === '')) {
            return $this->problem(403, 'csrf_validation_failed', !$logout || $method !== 'GET');
        }
        $session = $this->session($cookie);
        if ($logout) {
            return $this->logout($client, $request, $cookie, $session);
        }
        return $this->authenticated($client, $request, $cookie, $session, $check ? null : $proxy);
    }
    private function remaining(SessionData $data): int
    {
        return $this->lifetime - intdiv(Database::ms($this->clock->now()) - Database::ms($data->createdAt), 1000);
    }
    /** @param ?Secret $recorded Replaced with the session a later callback in this browser must end. */
    private function callback(#[\SensitiveParameter] ServerRequestInterface $request, DirectClient $client, BrowserRequestsInterface $pending, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] ?Secret &$recorded): ResponseInterface|BffCallbackError
    {
        $query = $request->getUri()->getQuery();
        $invalid = new BffCallbackError(ErrorCode::InvalidRequest, 'invalid sign-in response');
        try {
            $fields = self::fields($query);
        } catch (OAuth2Error|\InvalidArgumentException) {
            return $invalid;
        }
        try {
            $client->verifyAuthorizationResponseIssuer($query);
        } catch (\Throwable $error) {
            if ($error instanceof OAuth2Error && $error->error === ErrorCode::InvalidRequest) {
                return $invalid;
            }
            $this->warn('BFF issuer discovery failed');
            $code = $error instanceof OAuth2Error && $error->error === ErrorCode::TemporarilyUnavailable ? ErrorCode::TemporarilyUnavailable : ErrorCode::ServerError;
            return new BffCallbackError($code, 'could not check the authorization response issuer');
        }
        if (isset($fields['error'])) {
            $refusal = $fields['error'];
            $allowed = ['invalid_request','unauthorized_client','access_denied','unsupported_response_type','invalid_scope','server_error','temporarily_unavailable','interaction_required','login_required','account_selection_required','consent_required','request_not_supported','request_uri_not_supported','invalid_target'];
            $code = in_array($refusal, $allowed, true) ? ErrorCode::from($refusal) : OidcCallbackErrorCode::tryFrom($refusal) ?? ErrorCode::InvalidRequest;
            return new BffCallbackError($code, 'the authorization server refused the sign-in');
        }
        if (($fields['code'] ?? '') === '' || $pending->get($fields['state'] ?? '') === null) {
            return $invalid;
        }
        try {
            $saved = $client->exchangeAuthorizationCode($this->origin . $this->paths->callback . '?' . $query);
            $tokens = $saved->tokens;
        } catch (OAuth2Error $error) {
            return new BffCallbackError($error->error, 'could not exchange the authorization code');
        }
        $claims = null;
        if ($tokens->idToken !== null) {
            $claims = json_decode(Jwk::decode(explode('.', $tokens->idToken->expose())[1]), flags: JSON_THROW_ON_ERROR);
            if (!$claims instanceof \stdClass) {
                return $invalid;
            }
        }
        $legacy = $saved->maxAge === \Udibo\OAuth2\Absent::Value;
        $limit = $legacy ? $this->loginParameters->maxAge : $saved->maxAge;
        if ($limit !== null && ($claims !== null || ($legacy ? $this->loginParameters->scopeForwarded : $saved->scopeForwarded))) {
            $problem = \Udibo\OAuth2\Client\IdTokenVerifier::ageError($claims->auth_time ?? null, $limit, $this->clock->now()->getTimestamp());
            if ($problem !== null) {
                return new BffCallbackError(ErrorCode::LoginRequired, $problem);
            }
        }
        $user = $this->resolveUser === null ? $claims : ($this->resolveUser)($tokens, $claims);
        $time = $this->clock->now();
        $destination = $saved->returnTo ?? '';
        $session = new SessionData($tokens, $time, $time, $user, $this->issuer);
        foreach (array_unique([$cookie,$saved->replacesSession?->expose(),$recorded?->expose()]) as $prior) {
            if ($prior !== null && $prior !== '' && $prior !== Secret::PLACEHOLDER) {
                $this->sessions->destroy($prior);
            }
        }
        $recorded = null;
        $value = $this->sessions->create($session);
        if ($this->sameSite === 'Strict' && !$this->sessions instanceof EncryptedCookieSessionStore) {
            $recorded = self::recordable($value->expose());
        }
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
        }
        if ($this->rpInitiatedLogout && ($session !== null || !$this->csrf || $this->sameOrigin($request))) {
            $url = $client->endSession($session?->tokens->idToken, $url, true)->url?->expose() ?? $url;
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
        return $expires === null ? null : (int) round((Database::ms($expires) - Database::ms($this->clock->now())) / 1000);
    }
    /** @return array{SessionData,Secret} */
    private function renew(DirectClient $client, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $prior): array
    {
        $run = function (?RefreshLeaseInterface $lease) use ($client, $cookie, $prior): array {
            $active = $this->sessions->read($cookie) ?? throw new SessionUnavailable();
            if ($active->issuer !== $this->issuer || $this->remaining($active) <= 0) {
                throw new SessionUnavailable();
            }
            if (!$active->tokens->accessToken->matches($prior->tokens->accessToken->expose())
                || !($prior->tokens->refreshToken?->matches($active->tokens->refreshToken?->expose() ?? '') ?? false)) {
                return [$active,new Secret($cookie)];
            }
            $refresh = $active->tokens->refreshToken ?? throw new SessionUnavailable();
            try {
                $tokens = $client->refresh($active->tokens);
            } catch (OAuth2Error $error) {
                if ($error->error !== ErrorCode::InvalidGrant) {
                    throw new RefreshUnavailable(previous: $error);
                }
                $current = $this->session($cookie) ?? throw new SessionUnavailable();
                if (!$refresh->matches($current->tokens->refreshToken?->expose() ?? '')) {
                    return [$current,new Secret($cookie)];
                }
                if ($lease === null) {
                    $this->sessions->destroy($cookie);
                } elseif (!$lease->destroy($refresh->expose())) {
                    $current = $this->session($cookie) ?? throw new SessionUnavailable();
                    if ($refresh->matches($current->tokens->refreshToken?->expose() ?? '')) {
                        throw new RefreshUnavailable();
                    }
                    return [$current,new Secret($cookie)];
                }
                throw new SessionUnavailable();
            }
            $session = new SessionData($tokens, $active->createdAt, $this->clock->now(), $active->user, $this->issuer);
            return [$session,$lease === null ? $this->sessions->update($cookie, $session) : $lease->update($session)];
        };
        try {
            return $this->sessions instanceof RefreshLockStoreInterface ? $this->sessions->withRefreshLock($cookie, $run) : $run(null);
        } catch (SessionUnavailable|RefreshUnavailable $error) {
            throw $error;
        } catch (\RuntimeException $error) {
            throw new RefreshUnavailable(previous: $error);
        }
    }
    private function authenticated(DirectClient $client, #[\SensitiveParameter] ServerRequestInterface $request, #[\SensitiveParameter] string $cookie, #[\SensitiveParameter] ?SessionData $session, ?BffProxy $proxy): ResponseInterface
    {
        $changed = null;
        try {
            if ($proxy !== null) {
                [$session,$changed] = $this->active($client, $cookie, $session);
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
                $data = $this->state($session)->browserResponse();
                $response = $this->responses->createResponse(200)->withHeader('Content-Type', 'application/json')->withHeader('Cache-Control', 'no-store')->withHeader('Vary', 'Cookie')->withBody($this->streams->createStream(json_encode($data, JSON_THROW_ON_ERROR)));
            }
        } catch (SessionUnavailable) {
            return $this->set($this->problem(401, 'invalid_token'), $this->sessionName, null);
        } catch (\Throwable $failure) {
            $response = $this->failure($failure);
        }
        return $changed !== null && $session !== null ? $this->replaceCookie($request, $response, $cookie, $changed, max(0, $this->remaining($session))) : $response;
    }
}
