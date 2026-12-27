<?php

declare(strict_types=1);
use Nyholm\Psr7\{Factory\Psr17Factory,Response,ServerRequest};
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\{AuthRequestRecord,Secret};
use Udibo\OAuth2\Bff\{Bff,BffPaths,BffProxy,EncryptedCookieAuthRequestStorage,EncryptedCookieSessionStore,MemorySessionStore,SessionCookieTooLarge,SessionData,SessionStoreInterface,SessionUnavailable,VerifiedLogout};
use Udibo\OAuth2\Client\{ClientHttp,LogoutTokenSubject,TokenBundle};
use Udibo\OAuth2\Store\MemoryDpopReplayStore;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/Support.php';

final class BffAdapterTest extends TestCase
{
    use Refusals;
    private ManualClock $clock;
    private Secret $key;
    private Psr17Factory $factory;
    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@100'));
        $this->key = new Secret(random_bytes(32));
        $this->factory = new Psr17Factory();
    }
    private function transport(?Closure $send = null): ClientHttp
    {
        $psr = $this->createStub(ClientInterface::class);
        $psr->method('sendRequest')->willReturnCallback($send ?? static fn() => throw new RuntimeException('Unexpected transport call'));
        return new ClientHttp($psr, $this->factory, $this->factory);
    }
    private function build(SessionStoreInterface $store, ?ClientHttp $http = null, mixed ...$options): Bff
    {
        return new Bff('https://app.test', 'https://issuer.test', 'web', $http ?? $this->transport(), $this->clock, $this->factory, $this->factory, new EncryptedCookieAuthRequestStorage($this->key, 'app', $this->clock), $store, ...$options);
    }
    public function testSessionlessCrossSitePostStaysLocal(): void
    {
        $http = $this->transport(static fn() => new Response(200, ['Content-Type' => 'application/json'], json_encode([
            'issuer' => 'https://issuer.test',
            'end_session_endpoint' => 'https://issuer.test/end',
        ], JSON_THROW_ON_ERROR)));
        $app = $this->build(new MemorySessionStore($this->clock), $http, rpInitiatedLogout: true);
        $request = new ServerRequest('POST', '/auth/logout', ['Origin' => 'https://other.test']);
        $response = $app->handle($request);
        self::assertSame(303, $response->getStatusCode());
        self::assertSame('https://app.test/', $response->getHeaderLine('Location'));
        $same = $app->handle($request->withHeader('Origin', 'https://app.test'));
        self::assertStringStartsWith('https://issuer.test/end?', $same->getHeaderLine('Location'));
    }
    public function testLocalPsrMiddleware(): void
    {
        $sessions = new MemorySessionStore($this->clock);
        $app = $this->build($sessions);
        $now = $this->clock->now();
        $cookie = $sessions->create(new SessionData(new TokenBundle(new Secret('token'), 'Bearer'), $now, $now, issuer: 'https://issuer.test'));
        $request = new ServerRequest('GET', '/api', ['Cookie' => '__Host-oauth2_session=' . $cookie->expose(),'x-csrf' => '1']);
        $next = new class implements Psr\Http\Server\RequestHandlerInterface {
            public function handle(Psr\Http\Message\ServerRequestInterface $request): Psr\Http\Message\ResponseInterface
            {
                $context = $request->getAttribute(Udibo\OAuth2\Resource\AuthenticatedContext::class);
                return new Response(200, [], json_encode([$request->hasHeader('Authorization'),$context?->token->client->registration()->id]));
            }
        };
        $reader = $this->createStub(Udibo\OAuth2\Store\TokenReaderInterface::class);
        $reader->method('getToken')->willReturnCallback(static fn($token) => in_array($token, ['token','incoming'], true)
            ? new Udibo\OAuth2\Token(new Secret($token), new Udibo\OAuth2\ClientRegistration($token === 'token' ? 'browser' : 'machine'), scope: new Udibo\OAuth2\Scope('read')) : null);
        $server = new Udibo\OAuth2\Resource\ResourceServer($reader, $this->clock, $this->factory, $this->factory);
        $protect = $app->protect($server, new Udibo\OAuth2\Scope('read'));
        self::assertSame('[false,"browser"]', (string) $protect->process($request, $next)->getBody());
        self::assertSame('[true,null]', (string) $app->attachToken()->process($request, $next)->getBody());
        self::assertFalse($request->hasHeader('Authorization'));
        self::assertSame(403, $app->protect($server, new Udibo\OAuth2\Scope('write'))->process($request, $next)->getStatusCode());
        $plain = $request->withoutHeader('x-csrf');
        $refused = $protect->process($plain, $next);
        self::assertSame(403, $refused->getStatusCode());
        self::assertSame('Send the x-csrf header. See https://www.udibo.com/docs/oauth2/php/guides/add-sign-in', json_decode((string) $refused->getBody(), true)['error_description']);
        self::assertSame('[true,"machine"]', (string) $protect->process($plain->withHeader('Authorization', 'Bearer incoming'), $next)->getBody());
        self::assertSame(401, $protect->process($plain->withHeader('Authorization', 'Bearer unknown'), $next)->getStatusCode());
        self::assertSame(401, $protect->process($plain->withoutHeader('Cookie'), $next)->getStatusCode());
        self::assertSame(400, $protect->process($request->withAddedHeader('Cookie', '__Host-oauth2_session=other'), $next)->getStatusCode());
        $absolute = $plain->withUri($this->factory->createUri('https://app.test/api'))->withHeader('Authorization', 'Bearer incoming');
        self::assertSame(200, $protect->process($absolute->withHeader('Host', 'APP.TEST:443'), $next)->getStatusCode());
        $wire = $absolute->withRequestTarget('https://app.test/api');
        self::assertSame(200, $protect->process($wire, $next)->getStatusCode());
        foreach ([
            $absolute->withHeader('Host', 'other.test'),
            $absolute->withUri($this->factory->createUri('https://app.test./api')),
            $wire->withoutHeader('Host'),
            $absolute->withRequestTarget('https://other.test/api'),
        ] as $invalid) {
            self::assertSame(400, $protect->process($invalid, $next)->getStatusCode());
            self::assertSame(400, $server->process($invalid, $next)->getStatusCode());
        }
        self::assertSame(400, $protect->process($absolute->withoutHeader('Authorization')->withHeader('Host', 'other.test'), $next)->getStatusCode());
    }

    public function testPsrClockPrecision(): void
    {
        $store = new MemorySessionStore($this->clock);
        $now = $this->clock->now();
        $http = $this->transport(static fn($r) => $r->getUri()->getPath() === '/token' ? new Response(400, [], '{"error":"temporarily_unavailable"}') : new Response(200, [], '{"issuer":"https://issuer.test","token_endpoint":"https://issuer.test/token"}'));
        $app = $this->build($store, $http);
        $next = $this->createStub(Psr\Http\Server\RequestHandlerInterface::class);
        $next->method('handle')->willReturnCallback(static fn($request) => new Response($request->hasHeader('Authorization') ? 204 : 401));
        $request = static function ($refresh) use ($now, $store) {
            $tokens = new TokenBundle(new Secret('token'), 'Bearer', $now->modify('+30 seconds'), refreshToken: $refresh);
            $cookie = $store->create(new SessionData($tokens, $now, $now, issuer: 'https://issuer.test'));
            return new ServerRequest('GET', '/local', ['Cookie' => '__Host-oauth2_session=' . $cookie->expose(),'x-csrf' => '1']);
        };
        $refreshable = $request(new Secret('original'));
        $fixed = $request(null);
        self::assertSame(204, $app->attachToken()->process($refreshable, $next)->getStatusCode());
        self::assertSame(502, $this->build($store, $http, refreshSkewSeconds: 60)->attachToken()->process($refreshable, $next)->getStatusCode());
        $this->clock->set($now->modify('+1 millisecond'));
        $response = $app->attachToken()->process($refreshable, $next);
        self::assertSame(502, $response->getStatusCode());
        self::assertSame('temporarily_unavailable', json_decode((string) $response->getBody())->error);
        self::assertFalse($response->hasHeader('Set-Cookie'));
        $offline = $this->build($store, $this->transport(static fn() => throw new class extends RuntimeException implements Psr\Http\Client\ClientExceptionInterface {}));
        $resource = new Udibo\OAuth2\Resource\ResourceServer($this->createStub(Udibo\OAuth2\Store\TokenReaderInterface::class), $this->clock, $this->factory, $this->factory);
        foreach ([$offline->protect($resource), $offline->attachToken()] as $middleware) {
            $failure = $middleware->process($refreshable, $next);
            self::assertSame(502, $failure->getStatusCode());
            self::assertSame('temporarily_unavailable', json_decode((string) $failure->getBody())->error);
            self::assertFalse($failure->hasHeader('Set-Cookie'));
        }
        $this->clock->set($now->modify('+29999 milliseconds'));
        self::assertSame(204, $app->attachToken()->process($fixed, $next)->getStatusCode());
        $this->clock->set($now->modify('+30 seconds'));
        self::assertSame(401, $app->attachToken()->process($fixed, $next)->getStatusCode());
    }

    public function testPsrRefreshLeaseOutcomes(): void
    {
        $now = $this->clock->now();
        $original = new SessionData(new TokenBundle(new Secret('expired'), 'Bearer', $now, refreshToken: new Secret('first')), $now, $now, issuer: 'https://issuer.test');
        $updated = new SessionData(new TokenBundle(new Secret('fresh'), 'Bearer', refreshToken: new Secret('second')), $now, $now, issuer: 'https://issuer.test');
        $request = new ServerRequest('GET', '/local', ['Cookie' => '__Host-oauth2_session=example','x-csrf' => '1']);
        $next = $this->createStub(Psr\Http\Server\RequestHandlerInterface::class);
        $next->method('handle')->willReturnCallback(static fn($request) => new Response($request->getHeaderLine('Authorization') === 'Bearer fresh' ? 204 : 401));
        $rotated = new SessionData(new TokenBundle(new Secret('expired'), 'Bearer', refreshToken: new Secret('second')), $now, $now, issuer: 'https://issuer.test');
        $replacement = $this->createStub(Udibo\OAuth2\Bff\RefreshLockStoreInterface::class);
        $replacement->method('read')->willReturn($original, $rotated);
        $lock = $this->createStub(Udibo\OAuth2\Bff\RefreshLeaseInterface::class);
        $replacement->method('withRefreshLock')->willReturnCallback(static fn($cookie, $run) => $run($lock));
        $handler = $this->createStub(Psr\Http\Server\RequestHandlerInterface::class);
        $handler->method('handle')->willReturnCallback(static fn($req) => new Response($req->hasHeader('Authorization') ? 204 : 401));
        self::assertSame(204, $this->build($replacement)->attachToken()->process($request, $handler)->getStatusCode());
        foreach (['busy' => 502,'write' => 502,'lost' => 502,'removed' => 401,'before' => 204,'after' => 204] as $mode => $status) {
            $store = $this->createStub(Udibo\OAuth2\Bff\RefreshLockStoreInterface::class);
            $store->method('read')->willReturn($original, $original, $mode === 'before' ? $updated : $original, match ($mode) {
                'after' => $updated,
                'removed' => null,
                default => $original,
            });
            $lease = $this->createStub(Udibo\OAuth2\Bff\RefreshLeaseInterface::class);
            $lease->method('destroy')->willReturn(false);
            $lease->method('update')->willThrowException(new RuntimeException('lease expired'));
            $store->method('withRefreshLock')->willReturnCallback(static fn($cookie, $run) => $mode === 'busy' ? throw new RuntimeException('lock timeout') : $run($lease));
            $http = $this->transport(static fn($r) => $r->getUri()->getPath() !== '/token'
                ? new Response(200, [], '{"issuer":"https://issuer.test","token_endpoint":"https://issuer.test/token"}')
                : ($mode === 'write' ? new Response(200, [], '{"token_type":"Bearer","access_token":"new"}') : new Response(400, [], '{"error":"invalid_grant"}')));
            $response = $this->build($store, $http)->attachToken()->process($request, $next);
            self::assertSame($status, $response->getStatusCode(), $mode);
            if ($status === 502) {
                self::assertFalse($response->hasHeader('Set-Cookie'));
                self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
                self::assertSame('token refresh temporarily unavailable', json_decode((string) $response->getBody())->error_description);
            }
        }
    }

    public function testConfiguration(): void
    {
        $store = new MemorySessionStore($this->clock);
        $replay = new MemoryDpopReplayStore($this->clock);
        foreach ([
            fn() => $this->build($store, maxAgeSeconds: -1),
            fn() => $this->build($store, extraParams: ['scope' => 'a'], scope: new Udibo\OAuth2\Scope('b')),
            fn() => $this->build($store, extraParams: ['max_age' => '-1']),
            fn() => $this->build($store, extraParams: ['prompt' => 'login'], forwardedParams: ['Prompt']),
            fn() => new BffPaths(session: '/auth/login'),fn() => new BffPaths(login: 'login'),
            fn() => new BffProxy($this->transport(), 'https://up.test', '//bad'),
            fn() => new BffProxy($this->transport(), 'https://up.test/%'),
            fn() => new EncryptedCookieSessionStore([], 'app', $this->clock),
            fn() => new EncryptedCookieSessionStore(new Secret('short'), 'app', $this->clock),
            fn() => new EncryptedCookieSessionStore($this->key, 'app', $this->clock, 0),
            fn() => new EncryptedCookieAuthRequestStorage($this->key, 'app', $this->clock, maxPending: 4),
            fn() => new VerifiedLogout(new LogoutTokenSubject('op', null), new Secret(''), $this->clock->now()),
            fn() => $this->build($store, csrfHeader: 'Cookie'),
            fn() => $this->build($store, verifyLogout: static fn() => null),
            fn() => $this->build(new EncryptedCookieSessionStore($this->key, 'app', $this->clock), backchannelReplay: $replay),
            fn() => $this->build(new MemorySessionStore($this->clock, 34560001)),
            fn() => $this->build(new MemorySessionStore($this->clock), backchannelReplay: $replay),
        ] as $invalid) {
            $this->refusal($invalid, InvalidArgumentException::class);
        }
    }
    public function testCookieRestoresTheWrappedProviderSessionClaim(): void
    {
        $time = $this->clock->now();
        $store = new EncryptedCookieSessionStore($this->key, 'app', $this->clock);
        $reader = new Udibo\OAuth2\SealKey($this->key, 'udibo:oauth2:bff:session-cookie:v1:context:app');
        $claims = (object) ['sid' => 'provider-id','sub' => 'user'];
        foreach ([null, new Secret(str_repeat('x', 4000))] as $hint) {
            $tokens = new TokenBundle(new Secret('access'), 'Bearer', idToken: $hint, providerSession: new Secret('provider-id'));
            $cookie = $store->create(new SessionData($tokens, $time, $time, $claims))->expose();
            $body = $reader->unsealJson($cookie)->data;
            self::assertSame($claims->sid, $body->sid);
            self::assertEquals($claims, $body->user);
            $restored = $store->read($cookie);
            self::assertTrue($restored->user->sid->matches('provider-id'));
            self::assertEquals($claims, $restored->userClaims());
            self::assertStringNotContainsString('provider-id', print_r($restored, true) . json_encode($restored));
        }
    }

    public function testCookieKeyRotationAndByteLimits(): void
    {
        $time = $this->clock->now();
        $data = new SessionData(new TokenBundle(new Secret('token'), 'Bearer'), $time, $time, issuer: 'https://op.test');
        $old = new EncryptedCookieSessionStore($this->key, 'app', $this->clock);
        $cookie = $old->create($data)->expose();
        $current = new EncryptedCookieSessionStore([new Secret(random_bytes(32)),$this->key], 'app', $this->clock);
        $reader = new Udibo\OAuth2\SealKey($this->key, 'udibo:oauth2:bff:session-cookie:v1:context:app');
        self::assertSame($data->issuer, $reader->unsealJson($cookie)->data->iss);
        self::assertSame($data->issuer, $current->read($cookie)->issuer);
        $next = $current->update($cookie, $data);
        self::assertNull($old->read($next->expose()));
        self::assertNull($old->read(str_repeat('%', 100)));
        try {
            $old->update($next->expose(), $data);
            self::fail();
        } catch (SessionUnavailable) {
            $this->addToAssertionCount(1);
        }
        try {
            $old->create(new SessionData($data->tokens, $time, $time, (object) ['name' => str_repeat('x', 4000)]));
            self::fail();
        } catch (SessionCookieTooLarge) {
            $this->addToAssertionCount(1);
        }
        $pending = (new EncryptedCookieAuthRequestStorage($this->key, 'app', $this->clock))->forRequest('');
        $pending->set('first', new AuthRequestRecord(new Secret('first'), $time, str_repeat('a', 1600)));
        $pending->set('second', new AuthRequestRecord(new Secret('second'), $time, str_repeat('b', 1600)));
        self::assertNotNull($pending->cookie());
        self::assertNull($pending->take('first'));
        $pending->delete('second');
        self::assertNull($pending->cookie());
        $pending->set('huge', new AuthRequestRecord(new Secret('huge'), $time, str_repeat('a', 4000)));
        try {
            $pending->cookie();
            self::fail();
        } catch (SessionCookieTooLarge) {
            $pending->clear();
        }
        self::assertNull($pending->cookie());
    }
    public function testVerifierAndPsrStream(): void
    {
        $app = $this->build(new MemorySessionStore($this->clock), backchannelReplay: new MemoryDpopReplayStore($this->clock), verifyLogout: fn() => new VerifiedLogout(new LogoutTokenSubject('op', null), new Secret('jti'), new DateTimeImmutable('@150')));
        $request = new ServerRequest('POST', '/auth/backchannel', ['Content-Type' => 'application/x-www-form-urlencoded'], 'logout_token=example');
        self::assertSame(200, $app->handle($request)->getStatusCode());
        $request->getBody()->rewind();
        self::assertSame(400, $app->handle($request)->getStatusCode());
        self::assertSame(400, $app->handle(new ServerRequest('GET', '/auth/session', ['Cookie' => ['__Host-oauth2_session=a','__Host-oauth2_session=b']]))->getStatusCode());
        self::assertSame(400, $app->handle(new ServerRequest('GET', '/auth/login?return_to=a&return_to=b'))->getStatusCode());
    }
    public function testLoginPolicySnapshotInPsrAdapter(): void
    {
        $store = new MemorySessionStore($this->clock);
        $http = $this->transport(static fn($request) => new Response(200, [], $request->getUri()->getPath() === '/token'
            ? '{"token_type":"Bearer","access_token":"access"}'
            : '{"issuer":"https://issuer.test","authorization_endpoint":"https://issuer.test/start","token_endpoint":"https://issuer.test/token"}'));
        $prompt = 'login';
        $forward = 'scope';
        $app = $this->build($store, $http, scope: new Udibo\OAuth2\Scope('openid'), extraParams: ['prompt' => &$prompt,'max_age' => '0','MAX_AGE' => '86400'], forwardedParams: [&$forward,'ui_locales']);
        $prompt = 'none';
        $forward = 'acr_values';
        $login = $app->handle(new ServerRequest('GET', '/auth/login?scope=0&max_age=999&acr_values=low&prompt=none&ui_locales=fr'));
        $location = $login->getHeaderLine('Location');
        foreach (['scope=0','max_age=0','prompt=login','ui_locales=fr'] as $part) {
            self::assertStringContainsString($part, $location);
        }
        self::assertStringNotContainsString('acr_values', $location);
        self::assertSame(1, preg_match('/[?&]state=([^&]+)/', $location, $matches));
        $cookie = explode(';', $login->getHeaderLine('Set-Cookie'))[0];
        $response = $this->build($store, $http)->handle(new ServerRequest('GET', '/auth/callback?state=' . $matches[1] . '&code=fixture', ['Cookie' => $cookie]));
        self::assertSame('login_required', json_decode((string) $response->getBody())->error);
        $promptApp = $this->build($store, $http, forwardedParams: ['prompt'], extraParams: ['scope' => 'openid']);
        $quiet = $promptApp->handle(new ServerRequest('GET', '/auth/login?prompt='));
        self::assertStringNotContainsString('prompt=', $quiet->getHeaderLine('Location'));
        $invalid = $app->handle(new ServerRequest('GET', '/auth/login?scope=bad%20%20scope'));
        self::assertSame(400, $invalid->getStatusCode());
        $fallback = $app->handle(new ServerRequest('GET', '/auth/login?scope='));
        self::assertStringContainsString('scope=openid', $fallback->getHeaderLine('Location'));
        foreach (['state','client_id','redirect_uri','scope[]','nonce','response_mode','request','request_uri','code_challenge','MAX_AGE','acr_values'] as $name) {
            self::assertNotSame('', $this->refusal(fn() => $this->build($store, forwardedParams: [$name]), InvalidArgumentException::class)->getMessage());
        }
    }

    public function testAHostEndingInADotReachesNoCallbackHook(): void
    {
        $called = 0;
        $app = $this->build(new MemorySessionStore($this->clock), onCallbackError: static function () use (&$called) {
            $called++;
            return new Response(422);
        });
        $path = '/auth/callback?iss=https://issuer.test&error=registration_not_supported';
        self::assertSame(400, $app->handle(new ServerRequest('GET', 'https://app.test.' . $path))->getStatusCode());
        self::assertSame(400, $app->handle(new ServerRequest('GET', $path, ['Host' => 'app.test.:8443']))->getStatusCode());
        self::assertSame(0, $called);
        self::assertSame(422, $app->handle(new ServerRequest('GET', 'https://app.test' . $path))->getStatusCode());
        self::assertSame(1, $called);
    }

    public function testCallbackHookReceivesOnlyRecognizedRefusals(): void
    {
        $app = $this->build(new MemorySessionStore($this->clock), onCallbackError: static fn($request, $error) => new Response(422, [], $error->error->value));
        foreach (['registration_not_supported','invalid_request_uri','invalid_request_object'] as $name) {
            $response = $app->handle(new ServerRequest('GET', '/auth/callback?iss=https://issuer.test&error=' . $name));
            self::assertSame($name, (string) $response->getBody());
        }
        $app = $this->build(new MemorySessionStore($this->clock), $this->transport(static fn() => new Response(400, [], '{"error":"invalid_request"}')), onCallbackError: static fn($request, $error) => new Response(422, [], $error->error->value));
        $error = $app->handle(new ServerRequest('GET', '/auth/callback?error=access_denied'));
        self::assertSame('server_error', (string) $error->getBody());
    }

    public function testPsrCallbackHookUsesPinnedClockAndEncryptedState(): void
    {
        $key = \Udibo\OAuth2\Crypto\SigningKey::generate();
        $store = new MemorySessionStore($this->clock);
        $this->clock->advance(1000);
        foreach ([null,439,1161,440,900] as $auth) {
            $jwt = $key->sign((object) ['iss' => 'https://issuer.test','aud' => 'web','sub' => 'alice','iat' => 1100,'exp' => 1250,'auth_time' => $auth]);
            $transport = $this->transport(static fn($r) => match ($r->getUri()->getPath()) {
                '/.well-known/oauth-authorization-server' => new Response(200, [], '{"issuer":"https://issuer.test","authorization_endpoint":"https://issuer.test/auth?max_age=60","token_endpoint":"https://issuer.test/token","jwks_uri":"https://issuer.test/keys","id_token_signing_alg_values_supported":["ES256"]}'),
                '/token' => new Response(200, [], json_encode(['access_token' => 'test','token_type' => 'Bearer','id_token' => $jwt->expose()])),
                '/keys' => new Response(200, [], json_encode(['keys' => [$key->publicJwk()]])),
            });
            $login = $this->build($store, $transport, extraParams: $auth === 900 ? [] : ['max_age' => '0','MAX_AGE' => '86400'])->handle(new ServerRequest('GET', '/auth/login'));
            $url = $login->getHeaderLine('Location');
            self::assertStringContainsString($auth === 900 ? 'max_age=60' : 'max_age=0', $url);
            self::assertSame(1, preg_match('/[?&]state=([^&]+)/', $url, $matches));
            $cookie = explode(';', $login->getHeaderLine('Set-Cookie'))[0];
            $hook = static fn($request, $error) => new Response(422, [], $error->error->value);
            $app = $this->build($store, $transport, onCallbackError: $hook);
            $response = $app->handle(new ServerRequest('GET', '/auth/callback?state=' . $matches[1] . '&code=fixture', ['Cookie' => $cookie]));
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
            if ($auth === 440) {
                self::assertSame(302, $response->getStatusCode());
            } else {
                self::assertSame('login_required', (string) $response->getBody());
            }
        }
    }

    public function testStrictSignInsFinishedInParallelLeaveOneSession(): void
    {
        $key = \Udibo\OAuth2\Crypto\SigningKey::generate();
        $jwt = $key->sign((object) ['iss' => 'https://issuer.test','aud' => 'web','sub' => 'alice','iat' => 100,'exp' => 250]);
        $fetches = 0;
        $keys = static function () use (&$fetches, $key): Response {
            ++$fetches;
            return new Response(200, [], json_encode(['keys' => [$key->publicJwk()]]));
        };
        $discovery = new Udibo\OAuth2\Client\MemoryDiscoveryCache($this->clock);
        $transport = $this->transport(static fn($r) => match ($r->getUri()->getPath()) {
            '/.well-known/oauth-authorization-server' => new Response(200, [], '{"issuer":"https://issuer.test","authorization_endpoint":"https://issuer.test/auth","token_endpoint":"https://issuer.test/token","jwks_uri":"https://issuer.test/keys","id_token_signing_alg_values_supported":["ES256"]}'),
            '/token' => new Response(200, [], json_encode(['access_token' => 'test','token_type' => 'Bearer','id_token' => $jwt->expose()])),
            '/keys' => $keys(),
        });
        foreach (['Strict' => 1,'Lax' => 2] as $sameSite => $left) {
            $fetches = 0;
            $store = new MemorySessionStore($this->clock);
            $app = $this->build($store, $transport, sameSite: $sameSite, discovery: $discovery);
            $state = '';
            $send = static function (string $path) use ($app, &$state): Psr\Http\Message\ResponseInterface {
                $response = $app->handle(new ServerRequest('GET', $path, $state === '' ? [] : ['Cookie' => $state]));
                foreach ($response->getHeader('Set-Cookie') as $cookie) {
                    if (str_starts_with($cookie, '__Host-oauth2_login_state=')) {
                        $state = explode(';', $cookie)[0];
                    }
                }
                return $response;
            };
            $states = [];
            foreach ([0,1,2] as $_) {
                self::assertSame(1, preg_match('/[?&]state=([^&]+)/', $send('/auth/login')->getHeaderLine('Location'), $matches));
                $states[] = $matches[1];
            }
            $opened = [];
            foreach (array_slice($states, 0, 2) as $value) {
                $response = $send('/auth/callback?state=' . $value . '&code=fixture');
                self::assertSame(302, $response->getStatusCode());
                self::assertSame(1, preg_match('/__Host-oauth2_session=([^;,]+)/', implode(',', $response->getHeader('Set-Cookie')), $matches));
                $opened[] = $matches[1];
                $send('/auth/login');
                self::assertSame(400, $send('/auth/callback?state=unknown&code=fixture')->getStatusCode());
            }
            self::assertSame(1, $fetches);
            self::assertCount($left, array_filter($opened, static fn($id) => $store->read($id) !== null));
            self::assertNotNull($store->read($opened[1]));
        }
    }

    public function testRecordedSessionFollowsACookieChangedByARefresh(): void
    {
        $memory = new MemorySessionStore($this->clock);
        $store = new class ($memory) implements SessionStoreInterface {
            public function __construct(private readonly MemorySessionStore $memory) {}
            public function create(SessionData $session): Secret
            {
                return $this->memory->create($session);
            }
            public function read(string $cookie): ?SessionData
            {
                return $this->memory->read($cookie);
            }
            public function update(string $cookie, SessionData $session): Secret
            {
                $this->memory->destroy($cookie);
                return $this->memory->create($session);
            }
            public function destroy(string $cookie): void
            {
                $this->memory->destroy($cookie);
            }
        };
        $transport = $this->transport(static fn($r) => match ($r->getUri()->getPath()) {
            '/.well-known/oauth-authorization-server' => new Response(200, [], '{"issuer":"https://issuer.test","token_endpoint":"https://issuer.test/token"}'),
            '/token' => new Response(200, [], '{"access_token":"new","token_type":"Bearer","expires_in":300}'),
            '/v1/item' => new Response(200),
        });
        $now = $this->clock->now();
        $app = $this->build($store, $transport, sameSite: 'Strict', proxy: new BffProxy($transport, 'https://up.test/v1'));
        $next = $this->createStub(Psr\Http\Server\RequestHandlerInterface::class);
        $next->method('handle')->willReturn(new Response(200));
        $encode = static fn(string $id) => Udibo\OAuth2\Crypto\Jwk::encode($id);
        foreach ([$app->handle(...),static fn($request) => $app->attachToken()->process($request, $next)] as $send) {
            foreach ([true,false] as $same) {
                $old = $store->create(new SessionData(new TokenBundle(new Secret('old'), 'Bearer', refreshToken: new Secret('refresh'), accessTokenExpiresAt: $now), $now, $now, issuer: 'https://issuer.test'))->expose();
                $login = 'pending.s~' . $encode($same ? $old : 'other');
                $response = $send(new ServerRequest('GET', '/api/item', ['x-csrf' => '1','Cookie' => '__Host-oauth2_session=' . $old . '; __Host-oauth2_login_state=' . $login]));
                $cookies = implode("\n", $response->getHeader('Set-Cookie'));
                self::assertSame(1, preg_match('/__Host-oauth2_session=([^;]+)/', $cookies, $matches));
                self::assertNotSame($old, $matches[1]);
                self::assertSame($same, str_contains($cookies, '__Host-oauth2_login_state=pending.s~' . $encode($matches[1]) . ';'));
                self::assertSame($same, str_contains($cookies, '__Host-oauth2_login_state='));
            }
            foreach ([['pending', 'pending'], ['%22x.s~'], ['[REDACTED].s~']] as $values) {
                $old = $store->create(new SessionData(new TokenBundle(new Secret('old'), 'Bearer', refreshToken: new Secret('refresh'), accessTokenExpiresAt: $now), $now, $now, issuer: 'https://issuer.test'))->expose();
                $request = new ServerRequest('GET', '/api/item', ['x-csrf' => '1','Cookie' => '__Host-oauth2_session=' . $old]);
                foreach ($values as $value) {
                    $request = $request->withAddedHeader('Cookie', '__Host-oauth2_login_state=' . $value . (str_ends_with($value, '.s~') ? $encode($old) : ''));
                }
                $response = $app->attachToken()->process($request, $next);
                self::assertSame(200, $response->getStatusCode());
                self::assertCount(1, $response->getHeader('Set-Cookie'));
            }
        }
    }

    public function testPsrLocationAndCacheHeaders(): void
    {
        foreach (['next' => '/api/next','//remote.test' => null,'https://other.test/' => null,'/other' => null,'/v1/../x' => null] as $location => $expected) {
            $proxy = new BffProxy($this->transport(static fn() => new Response(303, ['Location' => $location,'Cache-Control' => 'public, max-age=5, s-maxage=400'])), 'https://up.test/v1');
            $out = $proxy->send(new ServerRequest('GET', '/api/item'), new Secret('token'), 'x-csrf');
            self::assertSame($expected, $out->getHeader('Location')[0] ?? null);
            self::assertSame('max-age=5, private', $out->getHeaderLine('Cache-Control'));
        }
        $this->expectException(Udibo\OAuth2\OAuth2Error::class);
        $proxy->send(new ServerRequest('GET', '/other'), new Secret('token'), 'x-csrf');
    }
    public function testPsrRefreshAndRevocationFailures(): void
    {
        $store = new EncryptedCookieSessionStore($this->key, 'app', $this->clock);
        $issuer = 'https://issuer.test';
        $now = $this->clock->now();
        $credentials = new TokenBundle(new Secret('token'), 'Bearer', $now, refreshToken: new Secret('original'));
        $request = function ($tokens, $origin) use ($now, $store) {
            $cookie = $store->create(new SessionData($tokens, $now, $now, issuer: $origin));
            return new ServerRequest('GET', '/auth/session', ['Cookie' => '__Host-oauth2_session=' . $cookie->expose(),'x-csrf' => '1']);
        };
        foreach (['invalid_grant' => 401,'temporarily_unavailable' => 502] as $error => $status) {
            $http = $this->transport(static fn($r) => $r->getUri()->getPath() === '/token' ? new Response(400, [], json_encode(['error' => $error])) : new Response(200, [], '{"issuer":"https://issuer.test","token_endpoint":"https://issuer.test/token"}'));
            $bff = $this->build($store, $http);
            $probe = $bff->handle($request($credentials, $issuer));
            self::assertSame(200, $probe->getStatusCode());
            self::assertSame('Cookie', $probe->getHeaderLine('Vary'));
            self::assertFalse($probe->hasHeader('Set-Cookie'));
            $state = json_decode((string) $probe->getBody());
            self::assertTrue($state->isAuthenticated);
            self::assertSame(0, $state->sessionExpiresIn);
            self::assertSame('/auth/logout', $state->logoutUrl);
            $next = $this->createStub(Psr\Http\Server\RequestHandlerInterface::class);
            $next->method('handle')->willReturnCallback(static function ($request) {
                self::assertFalse($request->hasHeader('Authorization'));
                return new Response(401);
            });
            $response = $bff->attachToken()->process($request($credentials, $issuer), $next);
            self::assertSame($status, $response->getStatusCode());
            self::assertSame($status === 401, $response->hasHeader('Set-Cookie'));
        }
        $bff = $this->build($store);
        self::assertFalse($bff->readSession($request($credentials, 'other'))->isAuthenticated);
        $req = $request(new TokenBundle(new Secret('token'), 'Bearer', $now->modify('+500 milliseconds')), $issuer);
        self::assertSame(1, $bff->readSession($req)->sessionExpiresIn);
        self::assertEquals($bff->readSession($req->withoutHeader('x-csrf'))->browserResponse(), json_decode((string) $bff->handle($req)->getBody()));
        $this->clock->advance(1);
        self::assertTrue($bff->readSession($req)->isAuthenticated);
        self::assertSame(0, $bff->readSession($req)->sessionExpiresIn);
        $indefinite = $request(new TokenBundle(new Secret('token'), 'Bearer'), $issuer);
        self::assertSame('{"isAuthenticated":true,"user":null,"sessionExpiresIn":null,"logoutUrl":"/auth/logout"}', json_encode($bff->readSession($indefinite)->browserResponse(), JSON_UNESCAPED_SLASHES));
        $logout = $request($credentials, $issuer)->withMethod('POST')->withUri($this->factory->createUri('/auth/logout'));
        self::assertSame(303, $bff->handle($logout)->getStatusCode());
    }
    public function testRotatedCookieSurvivesTransportFailure(): void
    {
        $clock = $this->clock;
        $store = new EncryptedCookieSessionStore($this->key, 'app', $clock);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('warning')->with('BFF request failed')->willThrowException(new RuntimeException());
        $http = $this->transport(static fn($request) => match ($request->getUri()->getPath()) {
            '/.well-known/oauth-authorization-server' => new Response(200, [], '{"issuer":"https://issuer.test","token_endpoint":"https://issuer.test/token"}'),
            '/token' => new Response(200, [], '{"token_type":"Bearer","access_token":"updated","refresh_token":"rotated","expires_in":300}'),
            default => throw new RuntimeException('private detail'),
        });
        $bff = $this->build($store, $http, proxy: new BffProxy($http, 'https://up.test/v1'), logger: $logger);
        $session = new SessionData(new TokenBundle(new Secret('expired'), 'Bearer', $clock->now(), refreshToken: new Secret('original')), $clock->now(), $clock->now(), issuer: 'https://issuer.test');
        $cookie = $store->create($session)->expose();
        $response = $bff->handle(new ServerRequest('GET', '/api/item', ['Cookie' => '__Host-oauth2_session=' . $cookie,'x-csrf' => '1']));
        self::assertSame(500, $response->getStatusCode());
        self::assertStringNotContainsString('private detail', (string) $response->getBody());
        self::assertSame(1, preg_match('/^__Host-oauth2_session=([^;]+)/', $response->getHeaderLine('Set-Cookie'), $matches));
        self::assertTrue($store->read($matches[1])->tokens->refreshToken->matches('rotated'));
        $next = $this->createStub(Psr\Http\Server\RequestHandlerInterface::class);
        $next->method('handle')->willReturnCallback(static function ($request) {
            self::assertSame('Bearer updated', $request->getHeaderLine('Authorization'));
            return new Response(204, ['Set-Cookie' => 'app=1']);
        });
        $req = new ServerRequest('GET', '/local', ['Cookie' => '__Host-oauth2_session=' . $store->create($session)->expose(),'x-csrf' => '1']);
        $rotated = $bff->attachToken()->process($req, $next);
        self::assertSame(204, $rotated->getStatusCode());
        self::assertSame('app=1', $rotated->getHeader('Set-Cookie')[0]);
        self::assertSame(1, preg_match('/^__Host-oauth2_session=([^;]+)/', $rotated->getHeader('Set-Cookie')[1], $matches));
        self::assertTrue($store->read($matches[1])->tokens->refreshToken->matches('rotated'));
    }
}
