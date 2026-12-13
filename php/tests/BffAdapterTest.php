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

final class BffAdapterTest extends TestCase
{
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
    public function testConfiguration(): void
    {
        $store = new MemorySessionStore($this->clock);
        $replay = new MemoryDpopReplayStore($this->clock);
        foreach ([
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
        ] as $invalid) {
            try {
                $invalid();
                self::fail();
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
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
        foreach (['invalid_grant' => 401,'temporarily_unavailable' => 500] as $error => $status) {
            $http = $this->transport(static fn($r) => $r->getUri()->getPath() === '/token' ? new Response(400, [], json_encode(['error' => $error])) : new Response(200, [], '{"issuer":"https://issuer.test","token_endpoint":"https://issuer.test/token"}'));
            $bff = $this->build($store, $http);
            self::assertSame($status, $bff->handle($request($credentials, $issuer))->getStatusCode());
        }
        $bff = $this->build($store);
        foreach ([$request($credentials, 'other'),$request(new TokenBundle(new Secret('token'), 'Bearer', $now), $issuer)] as $req) {
            self::assertFalse(json_decode((string) $bff->handle($req)->getBody())->isAuthenticated);
        }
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
    }
}
