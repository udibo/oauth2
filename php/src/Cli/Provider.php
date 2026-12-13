<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Cli;

use Psr\Http\Message\{ResponseInterface as Response,ServerRequestInterface as Request,ResponseFactoryInterface,StreamFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AuthenticationContext,ClientInterface,DefaultTokenPolicy,ErrorCode,OAuth2Error,Pkce,Scope,Secret,UserInterface};
use Udibo\OAuth2\Server\{AuthenticationOutcome,AuthenticationRequest,AuthorizationServer,AuthorizationCodeGrant,RefreshTokenGrant,ServerServices,Parameters};
use Udibo\OAuth2\Store\{MemoryUserService,MemoryClientService,MemoryTokenStore};

/** @internal Single-worker test issuer. Never mount these routes in production. */
final class Provider implements RequestHandlerInterface
{
    private const COOKIE = 'dev_idp_session';
    /** @var array<string,array{UserInterface,\DateTimeImmutable,?string,?bool}> */
    private array $sessions = [];
    /** @var array<string,array{int,string,string,string}> */
    private array $forms = [];
    /** @var MemoryUserService<UserInterface> */
    private MemoryUserService $users;
    /** @var AuthorizationServer<ClientInterface,UserInterface> */
    private AuthorizationServer $server;
    private readonly string $authority;
    private readonly string $prefix;
    private readonly string $cookieOptions;
    public function __construct(private readonly ProviderConfig $config, private readonly string $issuer, #[\SensitiveParameter] private readonly Secret $admin, private readonly ClockInterface $clock, private readonly ResponseFactoryInterface $responses, private readonly StreamFactoryInterface $streams, private readonly ?string $boundAuthority = null, private readonly \Random\Randomizer $random = new \Random\Randomizer())
    {
        if (strlen($admin->expose()) < 16 || !$admin->matches($admin->expose())) {
            throw new \InvalidArgumentException('Invalid development admin token');
        }
        $this->authority = strtolower(explode('/', explode('://', $issuer, 2)[1] ?? '')[0]);
        $this->prefix = rtrim((string) parse_url($issuer, PHP_URL_PATH), '/');
        $this->cookieOptions = '; Path=/; HttpOnly; SameSite=Lax' . (str_starts_with($issuer, 'https://') ? '; Secure' : '');
        $this->reset();
    }
    private function reset(): void
    {
        $this->forms = $this->sessions = [];
        /** @var MemoryUserService<UserInterface> $users */
        $users = new MemoryUserService();
        $this->users = $users;
        $config = $this->config;
        $profiles = [];
        $names = ['sub'];
        foreach ($config->users as [$user,$password,$claims]) {
            $users->add($user, $password);
            $profiles[$user->id()] = $claims;
            foreach (get_object_vars($claims) as $name => $_) {
                $names[] = (string) $name;
            }
        }
        sort($names);
        /** @var MemoryClientService<ClientInterface,UserInterface> $clients */
        $clients = new MemoryClientService($users);
        foreach ($config->clients as [$client,$secret,$owner]) {
            $clients->add($client, $secret, $owner);
        }
        $tokens = new MemoryTokenStore($clients, $users, $this->clock);
        $code = new AuthorizationCodeGrant($tokens->authorizationCodes(), static function (Request $request): ?UserInterface {
            $facts = self::facts($request);
            $facts->form = 'login';
            return $facts->user;
        }, static function (Request $request) use ($config): bool {
            $facts = self::facts($request);
            $facts->form = null;
            $input = $request->getAttribute(AuthenticationRequest::class);
            if ($facts->approved === null && ($config->consent || ($input instanceof AuthenticationRequest && in_array('consent', $input->prompt, true)))) {
                $facts->form = 'consent';
                throw new OAuth2Error(ErrorCode::ConsentRequired);
            }
            return $facts->approved ?? true;
        }, $config->requirePkce, static function (Request $request): AuthenticationOutcome {
            $facts = self::facts($request);
            return new AuthenticationOutcome(new AuthenticationContext($facts->time), $facts->fresh);
        });
        $enabled = $config->grants;
        $services = new ServerServices(
            $this->issuer,
            $clients,
            $tokens,
            $this->clock,
            $enabled['client_credentials'],
            $enabled['authorization_code'] ? $code : null,
            $enabled['refresh_token'] ? new RefreshTokenGrant() : null,
            new ProviderGenerator($this->issuer, $config, $this->clock),
            new DefaultTokenPolicy($this->clock, $config->lifetimeSeconds),
            $config->scopes,
            $config->keys,
            claims: static function (UserInterface $user, Scope $scope) use ($profiles): \stdClass {
                $output = new \stdClass();
                foreach (get_object_vars($profiles[$user->id()]) as $name => $value) {
                    $required = match ($name) {
                        'name','given_name','family_name','middle_name','nickname','preferred_username','profile','picture','website','gender','birthdate','zoneinfo','locale','updated_at' => 'profile',
                        'email','email_verified' => 'email','address' => 'address','phone_number','phone_number_verified' => 'phone',default => null,
                    };
                    if (!in_array($name, ['sub','iat','exp','iss','aud','auth_time','nonce','at_hash','azp','sid','amr','acr','c_hash','jti','nbf'], true) && ($required === null || in_array($required, $scope->tokens, true))) {
                        $output->{(string) $name} = $value;
                    }
                }
                return $output;
            },
            endSession: static function (Request $request, ?string $sub): void {
                $facts = self::facts($request);
                $facts->ended = $sub === null || $sub === $facts->user?->id();
            },
            legacyPassword: $enabled['password'] ? $users : null,
            claimsSupported: array_values(array_unique($names)),
        );
        $this->server = new AuthorizationServer($services, $this->responses, $this->streams);
    }
    private static function facts(Request $request): ProviderInteraction
    {
        $facts = $request->getAttribute(ProviderInteraction::class);
        if (!$facts instanceof ProviderInteraction) {
            throw new \LogicException();
        }
        return $facts;
    }
    public function handle(#[\SensitiveParameter] Request $request): Response
    {
        try {
            $path = $request->getUri()->getPath();
            $oauth = $path === '/.well-known/oauth-authorization-server' . $this->prefix;
            if (!in_array(strtolower($request->getHeaderLine('Host')), [$this->authority,$this->boundAuthority], true) || (!$oauth && !str_starts_with($path, $this->prefix . '/'))) {
                return $this->responses->createResponse(400);
            }
            $route = $oauth ? '/.well-known/oauth-authorization-server' : substr($path, strlen($this->prefix));
            if (str_starts_with($route, '/__admin/')) {
                return $this->control($request, $route)->withHeader('Cache-Control', 'no-store');
            }
            $origin = $request->getHeaderLine('Origin');
            if (!in_array($route, ['/token','/userinfo','/revoke','/jwks','/.well-known/openid-configuration','/.well-known/oauth-authorization-server'], true)) {
                return $this->browser($request, $route);
            }
            $allowed = in_array($origin, $this->config->origins, true);
            if ($request->getMethod() === 'OPTIONS' && $request->hasHeader('Origin') && $request->hasHeader('Access-Control-Request-Method')) {
                $response = $this->responses->createResponse($allowed ? 204 : 403)->withHeader('Cache-Control', 'no-store');
                if ($allowed) {
                    $response = $response->withHeader('Access-Control-Allow-Methods', 'GET, POST')->withHeader('Access-Control-Allow-Headers', 'authorization, content-type')->withHeader('Access-Control-Max-Age', '600');
                }
            } else {
                $response = $this->browser($request, $route);
            }
            $response = $response->withAddedHeader('Vary', 'Origin');
            return $allowed ? $response->withHeader('Access-Control-Allow-Origin', $origin) : $response;
        } catch (\Throwable) {
            return $this->responses->createResponse(400)->withHeader('Cache-Control', 'no-store');
        }
    }
    private static function cookie(#[\SensitiveParameter] Request $request, string $name): string
    {
        $value = '';
        foreach (explode(';', $request->getHeaderLine('Cookie')) as $pair) {
            if (str_starts_with(trim($pair), $name . '=')) {
                if ($value !== '') {
                    return '';
                }
                $value = substr(trim($pair), strlen($name) + 1);
            }
        }
        return hash('sha256', $value);
    }
    private function browser(#[\SensitiveParameter] Request $request, string $route): Response
    {
        $sid = self::cookie($request, self::COOKIE);
        $now = $this->clock->now()->getTimestamp();
        if (isset($this->sessions[$sid]) && $this->sessions[$sid][1]->getTimestamp() + 86400 <= $now) {
            unset($this->sessions[$sid]);
        }
        if ($route === '/' && $request->getMethod() === 'GET') {
            $page = '<!doctype html><title>Development identity provider</title><h1>' . htmlspecialchars($this->issuer) . '</h1><a href="' . htmlspecialchars($this->prefix) . '/login">Sign in</a>';
            return $this->responses->createResponse()->withHeader('Cache-Control', 'no-store')->withHeader('Content-Type', 'text/html; charset=utf-8')->withBody($this->streams->createStream($page));
        }
        if ($route === '/login' && $request->getMethod() === 'GET') {
            $target = Parameters::read($request, 65536, true)['return_to'] ?? '';
            if (!str_starts_with($target, $this->prefix . '/authorize?') || preg_match('/[^!-~]/D', $target) !== 0) {
                $target = $this->prefix . '/';
            }
            return $this->page('login', $target, $sid, '', '');
        }
        if ($route === '/login' || $route === '/consent') {
            return $this->submit($request, substr($route, 1), $sid);
        }
        if ($route === '/logout') {
            $request = $request->withUri($request->getUri()->withPath($this->prefix . '/end_session'));
        }
        $target = '';
        $fields = [];
        if ($route === '/authorize') {
            $fields = Parameters::read($request, 65536, true);
            if ($request->getMethod() === 'POST') {
                $request = $request->withMethod('GET')->withUri($request->getUri()->withQuery(http_build_query($fields, '', '&', PHP_QUERY_RFC3986)));
            }
            $target = $this->prefix . '/authorize?' . $request->getUri()->getQuery();
        }
        [$user,$when,$for,$choice] = $this->sessions[$sid] ?? [null,null,null,null];
        $matched = $target === $for;
        if ($matched) {
            $this->sessions[$sid][2] = null;
        }
        $facts = new ProviderInteraction($user, $when, $matched, $matched ? $choice : null);
        $response = $this->server->handle($request->withAttribute(ProviderInteraction::class, $facts));
        if (in_array($route, ['/logout','/end_session'], true)) {
            if ($response->getStatusCode() === 302) {
                $response = $response->withStatus(303);
            } else {
                $title = $response->getStatusCode() === 200 ? 'Signed out' : 'Invalid logout request';
                $response = $response->withHeader('Content-Type', 'text/html; charset=utf-8')->withHeader('Cache-Control', 'no-store')->withBody($this->streams->createStream('<!doctype html><title>' . $title . '</title><h1>' . $title . '</h1>'));
            }
        }
        if ($facts->ended) {
            unset($this->sessions[$sid]);
            return $response->withHeader('Set-Cookie', self::COOKIE . '=; Max-Age=0' . $this->cookieOptions);
        }
        if ($facts->form !== null && $response->getStatusCode() === 302 && !in_array('none', explode(' ', $fields['prompt'] ?? ''), true)) {
            return $this->page($facts->form, $target, $sid, $fields['client_id'] ?? '', $fields['scope'] ?? '');
        }
        return $response;
    }
    private function page(string $kind, #[\SensitiveParameter] string $target, string $sid, string $client, string $scope): Response
    {
        $token = bin2hex($this->random->getBytes(32));
        $binding = bin2hex($this->random->getBytes(32));
        if (count($this->forms) >= 1024) {
            unset($this->forms[array_key_first($this->forms)]);
        }
        $this->forms[hash('sha256', $kind . $token)] = [$this->clock->now()->getTimestamp() + 300,$target,$sid,hash('sha256', $binding)];
        $controls = $kind === 'login' ? '<label>Username <input id="username" name="username" required></label><label>Password <input id="password" name="password" type="password" required></label><button id="sign-in">Sign in</button>' : 'Allow ' . htmlspecialchars($client) . ' to access ' . htmlspecialchars($scope) . '? <button name="decision" value="approve">Allow</button><button name="decision" value="deny">Deny</button>';
        $html = '<!doctype html><title>Development identity provider</title><form method="post" action="' . htmlspecialchars($this->prefix) . '/' . $kind . '"><input type="hidden" name="form_token" value="' . $token . '">' . $controls . '</form>';
        return $this->responses->createResponse()->withHeader('Set-Cookie', 'dev_idp_' . $kind . '=' . $binding . $this->cookieOptions)->withHeader('Content-Type', 'text/html; charset=utf-8')->withHeader('Cache-Control', 'no-store')->withHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")->withHeader('Referrer-Policy', 'no-referrer')->withBody($this->streams->createStream($html));
    }
    private function submit(#[\SensitiveParameter] Request $request, string $kind, string $sid): Response
    {
        if ($request->getMethod() !== 'POST') {
            return $this->responses->createResponse(405);
        }
        $fields = Parameters::read($request, 65536);
        $key = hash('sha256', $kind . ($fields['form_token'] ?? ''));
        $form = $this->forms[$key] ?? null;
        unset($this->forms[$key]);
        if ($form === null || $form[0] <= $this->clock->now()->getTimestamp() || !hash_equals($form[2], $sid) || !hash_equals($form[3], self::cookie($request, 'dev_idp_' . $kind))) {
            return $this->responses->createResponse(403);
        }
        $response = $this->responses->createResponse(303)->withHeader('Location', $form[1])->withHeader('Cache-Control', 'no-store');
        if ($kind === 'login') {
            $user = $this->users->getAuthenticated($fields['username'] ?? '', $fields['password'] ?? '');
            if ($user === null) {
                return $this->responses->createResponse(401);
            }
            unset($this->sessions[$sid]);
            return $response->withHeader('Set-Cookie', self::COOKIE . '=' . $this->session($user, $form[1]) . $this->cookieOptions);
        }
        if (!isset($this->sessions[$sid])) {
            return $this->responses->createResponse(403);
        }
        $this->sessions[$sid][2] = $form[1];
        $this->sessions[$sid][3] = ($fields['decision'] ?? '') === 'approve';
        return $response;
    }
    private function session(UserInterface $user, ?string $target = null): string
    {
        if (count($this->sessions) >= 1024) {
            unset($this->sessions[array_key_first($this->sessions)]);
        }
        $id = bin2hex($this->random->getBytes(32));
        $this->sessions[hash('sha256', $id)] = [$user,$this->clock->now(),$target,null];
        return $id;
    }
    /** @param array<string,mixed> $data */
    private function json(#[\SensitiveParameter] array $data): Response
    {
        return $this->responses->createResponse()->withHeader('Content-Type', 'application/json')->withBody($this->streams->createStream(json_encode($data, JSON_THROW_ON_ERROR)));
    }
    private function control(#[\SensitiveParameter] Request $request, string $route): Response
    {
        if ($request->hasHeader('Origin')) {
            return $this->responses->createResponse(403);
        }
        if (!$this->admin->matches($request->getHeaderLine('X-Admin-Token'))) {
            return $this->responses->createResponse(401);
        }
        if ($request->getMethod() === 'POST' && strtolower(trim(explode(';', $request->getHeaderLine('Content-Type'))[0])) !== 'application/json') {
            return $this->responses->createResponse(415);
        }
        if ($route === '/__admin/state' && $request->getMethod() === 'GET') {
            $users = $clients = [];
            foreach ($this->config->users as [$user]) {
                $users[] = ['id' => $user->id(),'username' => $user->username()];
            }
            foreach ($this->config->clients as [$client,$secret,,$audience]) {
                $clients[] = array_filter(['id' => $client->id,'confidential' => $secret !== null,'redirectUris' => $client->redirectUris,'grants' => $client->grants,'accessTokenFormat' => $client->accessTokenFormat,'audience' => $audience], static fn(mixed $value) => $value !== null);
            }
            return $this->json(['issuer' => $this->issuer,'users' => $users,'clients' => $clients,'sessions' => count($this->sessions)]);
        }
        if ($request->getMethod() !== 'POST') {
            return $this->responses->createResponse(405);
        }
        if ($route === '/__admin/reset') {
            $this->reset();
            return $this->json(['reset' => true]);
        }
        $input = json_decode((string) $request->getBody(), depth: 8, flags: JSON_THROW_ON_ERROR);
        if (!$input instanceof \stdClass) {
            return $this->responses->createResponse(400);
        }
        foreach ($this->config->users as [$user]) {
            if (isset($input->userId) ? $input->userId !== $user->id() : ($input->username ?? null) !== $user->username()) {
                continue;
            }
            if ($route === '/__admin/session') {
                $id = $this->session($user);
                return $this->json(['sessionId' => $id,'cookie' => self::COOKIE,'user' => ['id' => $user->id(),'username' => $user->username()]])->withHeader('Set-Cookie', self::COOKIE . '=' . $id . $this->cookieOptions);
            }
            if ($route === '/__admin/tokens') {
                return $this->issue($request, $input, $user);
            }
        }
        return $this->responses->createResponse(400);
    }
    private function issue(#[\SensitiveParameter] Request $request, \stdClass $body, UserInterface $user): Response
    {
        foreach ($this->config->clients as [$client,$secret]) {
            if (($body->clientId ?? null) !== $client->id) {
                continue;
            }
            $uri = $body->redirectUri ?? $client->redirectUris[0] ?? null;
            $scope = $body->scope ?? (string) $this->config->scopes;
            if (!is_string($uri) || !is_string($scope)) {
                break;
            }
            $verifier = Pkce::generateVerifier($this->random);
            $query = http_build_query(['response_type' => 'code','client_id' => $client->id,'redirect_uri' => $uri,'scope' => $scope,'state' => bin2hex($this->random->getBytes(16)),'code_challenge' => Pkce::challenge($verifier),'code_challenge_method' => 'S256'], '', '&', PHP_QUERY_RFC3986);
            $base = $request->getUri()->withQuery('');
            $internal = $request->withoutHeader('Authorization')->withoutHeader('X-Admin-Token')->withoutHeader('DPoP')->withAttribute(ProviderInteraction::class, new ProviderInteraction($user, $this->clock->now(), true, true));
            $reply = $this->server->handle($internal->withMethod('GET')->withUri($base->withPath($this->prefix . '/authorize')->withQuery($query)));
            $location = $reply->getHeaderLine('Location');
            if (preg_match('/[?&]code=([^&]+)/', $location, $match) !== 1) {
                break;
            }
            $form = http_build_query(['grant_type' => 'authorization_code','client_id' => $client->id,'client_secret' => $secret?->expose(),'redirect_uri' => $uri,'code' => rawurldecode($match[1]),'code_verifier' => $verifier->expose()], '', '&', PHP_QUERY_RFC3986);
            return $this->server->handle($internal->withUri($base->withPath($this->prefix . '/token'))->withHeader('Content-Type', 'application/x-www-form-urlencoded')->withBody($this->streams->createStream($form)));
        }
        return $this->responses->createResponse(400);
    }
}
