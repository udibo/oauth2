<?php

declare(strict_types=1);
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Testing\{InProcessIssuer,ManualClock,MemoryAuthorizationServer};
use Udibo\OAuth2\Secret;

final class TestingFixturesTest extends TestCase
{
    public function testApplication(): void
    {
        require __DIR__ . '/../examples/testing.php';
        self::assertSame('read', $tokens->scope);
        self::assertNull($store->read($browser->cookie()->expose()));
        self::assertSame($tokens, $browser->session->tokens);
        $fresh = $fixture->authorize($client->login(extra: ['prompt' => 'login'])->url, authentication: new \Udibo\OAuth2\Server\AuthenticationOutcome(new \Udibo\OAuth2\AuthenticationContext($clock->now()), true));
        self::assertStringContainsString('code=', $fresh->getHeaderLine('Location'));
        $session = \Udibo\OAuth2\Testing\BffSessionFixture::authenticated($store, $clock, $fixture->tokens, $app, $fixture->users->get('42'), new \Udibo\OAuth2\Scope('read'));
        self::assertSame('42', $fixture->tokens->getToken($session->session->tokens->accessToken->expose())->user->id());
        $session->forceTokenExpiry();
        self::assertEquals($clock->now(), $session->read()->tokens->accessTokenExpiresAt);
        $empty = new \Udibo\OAuth2\Testing\BffSessionFixture($store, $clock);
        self::assertNotNull($empty->read());
        $denied = $fixture->authorize($client->login()->url, approve: false);
        self::assertStringContainsString('error=access_denied', $denied->getHeaderLine('Location'));
        self::assertNotNull($fixture->clients->get('reports'));
        self::assertNotNull($fixture->users->get('42'));
        $request = $factory->createRequest('GET', 'https://issuer.example/.well-known/oauth-authorization-server')->withHeader('Accept', 'application/json');
        self::assertSame(200, $fixture->transport->sendRequest($request)->getStatusCode());
        $this->expectException(InvalidArgumentException::class);
        $fixture->authorize(new Secret('https://elsewhere.example/oauth2/authorize'));
    }
    public function testPathIssuerWithNormalizedAuthority(): void
    {
        $issuer = 'https://Issuer.Example:443/tenant';
        $clock = new \Udibo\OAuth2\Testing\ManualClock(new DateTimeImmutable('@1000'));
        $factory = new \Nyholm\Psr7\Factory\Psr17Factory();
        $redirect = 'https://app.example/callback';
        $app = new \Udibo\OAuth2\ClientRegistration('reports', [\Udibo\OAuth2\GrantType::AuthorizationCode], [$redirect]);
        $fixture = new MemoryAuthorizationServer($factory, $clock, $issuer, [[new \Udibo\OAuth2\User('42', 'alice'), new Secret('fixture')]], [[$app]]);
        $http = new \Udibo\OAuth2\Client\ClientHttp($fixture->transport, $factory, $factory);
        $client = new \Udibo\OAuth2\Client\DirectClient($http, $clock, new \Udibo\OAuth2\Store\MemoryAuthRequestStorage($clock), $issuer, 'reports', $redirect);
        $approved = $fixture->authorize($client->login()->url);
        $tokens = $client->callback($approved->getHeaderLine('Location'));
        self::assertNotNull($fixture->tokens->getToken($tokens->accessToken->expose()));
    }
    public function testNoUser(): void
    {
        $server = new MemoryAuthorizationServer(new Psr17Factory(), new ManualClock(new DateTimeImmutable()), deviceCode: false);
        self::assertNull($server->services->devices);
        $this->expectException(LogicException::class);
        $server->authorize(new Secret('http://localhost/oauth2/authorize'));
    }
    public function testOrigin(): void
    {
        $f = new Psr17Factory();
        $server = new MemoryAuthorizationServer($f, new ManualClock(new DateTimeImmutable()));
        $this->expectException(Psr\Http\Client\ClientExceptionInterface::class);
        $server->transport->sendRequest($f->createRequest('GET', 'http://localhost:9001/oauth2/token'));
    }
    public function testIssuer(): void
    {
        $f = new Psr17Factory();
        $server = new MemoryAuthorizationServer($f, new ManualClock(new DateTimeImmutable()));
        $this->expectException(InvalidArgumentException::class);
        new InProcessIssuer('https://idp.example/?foo', $server->server, $f);
    }

    public function testEndpointBindings(): void
    {
        $f = new Psr17Factory();
        $clock = new ManualClock(new DateTimeImmutable());
        $fixture = new MemoryAuthorizationServer($f, $clock, endpoints: ['/token' => 'https://token.example/grant']);
        self::assertSame(405, $fixture->transport->sendRequest($f->createRequest('GET', 'https://token.example/grant'))->getStatusCode());
        foreach (['http://localhost/grant','http://localhost/oauth2/authorize','http://localhost/end_session'] as $uri) {
            try {
                $fixture->transport->sendRequest($f->createRequest('GET', $uri));
                self::fail($uri);
            } catch (Psr\Http\Client\ClientExceptionInterface) {
                self::addToAssertionCount(1);
            }
        }
        $this->expectException(InvalidArgumentException::class);
        new InProcessIssuer('http://localhost', $fixture->server, $f, ['/token' => 'http://localhost/token?query']);
    }
    public function testExpiredSession(): void
    {
        require __DIR__ . '/../examples/testing.php';
        $this->expectException(LogicException::class);
        $browser->forceTokenExpiry();
    }
    public function testInvalidLifetime(): void
    {
        require __DIR__ . '/../examples/testing.php';
        $this->expectException(InvalidArgumentException::class);
        \Udibo\OAuth2\Testing\BffSessionFixture::authenticated($store, $clock, $fixture->tokens, $app, accessTokenLifetimeSeconds: 0);
    }
}
