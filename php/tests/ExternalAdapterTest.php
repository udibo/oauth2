<?php

declare(strict_types=1);
use Udibo\OAuth2\Identity\{GithubProvider,DiscordProvider,ExternalAuthorizationUrlInput};
use Udibo\OAuth2\Identity\OidcProvider;
use PHPUnit\Framework\TestCase;
use Nyholm\Psr7\{Response,Factory\Psr17Factory};
use Psr\Http\Client\ClientInterface;
use Udibo\OAuth2\Client\{ClientAuthentication,ClientHttp};
use Udibo\OAuth2\Identity\{ExternalAuthError,ExternalAuthErrorCode,ExternalAuthFlow,ExternalProfileInput,OAuth2ProfileMapping,OAuth2Provider,StoredExternalAuthTransient};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/Support.php';

final class ExternalAdapterTest extends TestCase
{
    use Refusals;
    private function provider(string $body, ?string $userInfo = null): OAuth2Provider
    {
        $psr = $this->createStub(ClientInterface::class);
        $psr->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], $body));
        $factory = new Psr17Factory();
        return new OAuth2Provider('provider', 'Provider', 'https://site.test/start', 'https://site.test/token', 'client', new Secret('secret'), static fn(stdClass $data) => new OAuth2ProfileMapping($data->user), new ClientHttp($psr, $factory, $factory), ['default'], $userInfo, scopes: ['0']);
    }
    public function testMicrosoftCacheIsolation(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $cache = new \Udibo\OAuth2\Client\MemoryDiscoveryCache($clock);
        $issuer = 'https://login.microsoftonline.com/common/v2.0';
        $doc = (object) ['issuer' => 'https://login.microsoftonline.com/{tenantid}/v2.0','authorization_endpoint' => 'https://site.test/auth','token_endpoint' => 'https://site.test/token','jwks_uri' => 'https://site.test/jwks'];
        $psr = $this->createMock(ClientInterface::class);
        $psr->expects(self::once())->method('sendRequest')->willReturn(new Response(200, [], json_encode($doc, JSON_THROW_ON_ERROR)));
        $factory = new Psr17Factory();
        $http = new ClientHttp($psr, $factory, $factory);
        $provider = new \Udibo\OAuth2\Identity\MicrosoftProvider('common', 'app', $http, $clock, new Secret('test'), discoveryCache: $cache);
        $flow = new ExternalAuthFlow($provider, $clock);
        $flow->start('https://site.test/callback');
        $flow->start('https://site.test/callback');
        foreach ([$cache,new \Udibo\OAuth2\Client\MemoryDiscoveryCache($clock)] as $shared) {
            $oidc = $this->createMock(ClientInterface::class);
            $oidc->expects(self::atLeastOnce())->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], json_encode($doc, JSON_THROW_ON_ERROR)));
            $generic = new OidcProvider($issuer, 'app', new ClientHttp($oidc, $factory, $factory), $clock, discoveryCache: $shared);
            try {
                (new ExternalAuthFlow($generic, $clock))->start('https://site.test/callback');
                self::fail('OIDC accepted a template');
            } catch (ExternalAuthError $error) {
                self::assertSame(ExternalAuthErrorCode::Configuration, $error->error);
            }
        }
        $loaded = false;
        $cache->resolve($issuer, static function () use (&$loaded, $issuer): stdClass {
            $loaded = true;
            return (object) ['issuer' => $issuer];
        });
        self::assertTrue($loaded);
        $poisoned = new \Udibo\OAuth2\Client\MemoryDiscoveryCache($clock);
        $doc->issuer = $issuer;
        $poisoned->resolve($issuer . '#microsoft', static fn(): stdClass => (object) ['issuer' => $issuer . '#microsoft','document' => $doc]);
        $other = new \Udibo\OAuth2\Identity\MicrosoftProvider('common', 'app', $http, $clock, new Secret('test'), discoveryCache: $poisoned);
        $this->expectException(ExternalAuthError::class);
        (new ExternalAuthFlow($other, $clock))->start('https://site.test/callback');
    }

    public function testPsrResponseAndStoredRoundTrip(): void
    {
        $provider = $this->provider("\xef\xbb\xbf" . '{"access_token":"opaque","user":"0"}');
        self::assertSame('Provider', $provider->displayName());
        $flow = new ExternalAuthFlow($provider, new ManualClock(new DateTimeImmutable('@0')));
        $start = $flow->start('https://site.test/callback');
        self::assertStringContainsString('scope=0', $start->url->expose());
        $document = StoredExternalAuthTransient::fromTransient($start->transient);
        self::assertStringNotContainsString($start->transient->state->expose(), print_r($document, true));
        $transient = $document->restore();
        $profile = $flow->finish('/callback?state=' . $transient->state->expose() . '&code=0#fragment', $transient);
        self::assertSame('0', $profile->subject);
        self::assertEquals(new stdClass(), $profile->raw);
        $this->expectException(InvalidArgumentException::class);
        new ExternalAuthFlow($provider, new ManualClock(new DateTimeImmutable('@0')), 0);
    }
    public function testStoredTypesAndTimes(): void
    {
        foreach (['[]','{}','{"state":"s","provider":"p","redirectUri":"url","createdAt":"today"}'] as $record) {
            $this->refusal(fn() => (new StoredExternalAuthTransient(new Secret($record)))->restore(), UnexpectedValueException::class);
        }
    }
    public function testProviderErrorsHideInputs(): void
    {
        foreach (['{"access_token":"invalid\nvalue"}','{"access_token":"[REDACTED]"}','[]'] as $body) {
            $provider = $this->provider($body, 'https://site.test/profile');
            try {
                $provider->fetchProfile(new ExternalProfileInput(new Secret('code-123'), 'https://site.test/callback'));
                self::fail('Expected a provider failure');
            } catch (ExternalAuthError $error) {
                self::assertTrue($error->upstream);
                self::assertNull($error->getPrevious());
                self::assertStringNotContainsString('code-123', $error->getMessage());
            }
        }
        $error = new ExternalAuthError("label\n", ExternalAuthErrorCode::NonceMismatch, true);
        self::assertStringNotContainsString("\n", $error->getMessage());
    }

    public function testGithubIdentifiesBothRestRequestsWithoutTransportDefaults(): void
    {
        $factory = new Psr17Factory();
        $psr = $this->createStub(ClientInterface::class);
        $agents = [];
        $psr->method('sendRequest')->willReturnCallback(static function ($request) use (&$agents) {
            if ($request->getMethod() === 'POST') {
                return new Response(200, [], '{"access_token":"test","token_type":"bearer","expires_in":28800,"refresh_token":"unused"}');
            }
            $path = $request->getUri()->getPath();
            $agents[$path] = $request->getHeaderLine('User-Agent');
            return new Response(200, [], $path === '/user' ? '{"id":42,"login":"octocat"}' : '[]');
        });
        $github = new GithubProvider('id', new Secret('key'), new ClientHttp($psr, $factory, $factory));
        $github->fetchProfile(new ExternalProfileInput(new Secret('code'), 'https://app.test/callback', new Secret('verifier')));
        self::assertSame(['/user' => 'udibo-oauth2','/user/emails' => 'udibo-oauth2'], $agents);
    }
    public function testSocialProviderConfiguration(): void
    {
        $factory = new Psr17Factory();
        $http = new ClientHttp($this->createStub(ClientInterface::class), $factory, $factory);
        foreach ([fn() => new GithubProvider('id', new Secret(''), $http),fn() => DiscordProvider::create('id', new Secret(''), $http)] as $create) {
            try {
                $create();
                self::fail('Expected missing client secret refusal');
            } catch (ExternalAuthError $error) {
                self::assertSame(ExternalAuthErrorCode::Configuration, $error->error);
            }
        }
        $github = new GithubProvider('id', new Secret('key'), $http);
        self::assertSame('GitHub', $github->displayName());
        $subject = new ReflectionMethod(GithubProvider::class, 'subject');
        self::assertSame('18446744073709551615', $subject->invoke(null, '18446744073709551615'));
        foreach ([$github,DiscordProvider::create('id', new Secret('key'), $http)] as $provider) {
            $request = new ExternalAuthorizationUrlInput('https://app.test/callback', new Secret('state'), [], nonce: new Secret('nonce-value'));
            self::assertStringNotContainsString('nonce-value', $provider->buildAuthorizationUrl($request)->expose());
        }
    }

    public function testOidcConfigurationAndPsrMetadataFallback(): void
    {
        $psr = $this->createStub(ClientInterface::class);
        $requested = [];
        $psr->method('sendRequest')->willReturnCallback(static function ($request) use (&$requested) {
            $requested[] = $request->getUri()->getPath();
            return count($requested) === 1 ? new Response(503) : new Response(200, [], '{"issuer":"https://id.test/app","authorization_endpoint":"https://id.test/start"}');
        });
        $factory = new Psr17Factory();
        $http = new ClientHttp($psr, $factory, $factory);
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $provider = new OidcProvider('https://id.test/app', 'web', $http, $clock);
        self::assertSame('OpenID Connect', $provider->displayName());
        $start = (new ExternalAuthFlow($provider, $clock))->start('https://app.test/callback');
        self::assertStringStartsWith('https://id.test/start?', $start->url->expose());
        self::assertSame(['/app/.well-known/oauth-authorization-server','/app/.well-known/openid-configuration'], $requested);
        foreach ([fn() => new OidcProvider('https://id.test', 'web', $http, $clock, clockToleranceSeconds: -1),fn() => new OidcProvider('https://id.test', 'web', $http, $clock, new Secret('')),fn() => new OidcProvider('https://id.test', 'web', $http, $clock, new Secret('secret'), authentication: ClientAuthentication::None),fn() => new OAuth2Provider('example', 'Example', 'https://id.test/start', 'https://id.test/token', 'web', new Secret('secret'), static fn() => new OAuth2ProfileMapping('1'), $http, authentication: ClientAuthentication::None),fn() => $provider->buildAuthorizationUrl(new ExternalAuthorizationUrlInput('https://app.test/callback', new Secret('state'), []))] as $check) {
            try {
                $check();
                self::fail('Expected configuration failure');
            } catch (ExternalAuthError $error) {
                self::assertSame(ExternalAuthErrorCode::Configuration, $error->error);
            }
        }
    }

    public function testPsrCacheAndNativeFieldTypes(): void
    {
        $factory = new Psr17Factory();
        $psr = $this->createStub(ClientInterface::class);
        $psr->method('sendRequest')->willReturnCallback(static function ($request) {
            if ($request->getMethod() === 'GET') {
                return new Response(200, [], '{"issuer":"https://id.test","token_endpoint":"https://id.test/token"}');
            }
            self::assertStringContainsString('client_id=public', (string) $request->getBody());
            return new Response(200, [], '{"id_token":"jwt","access_token":"token","expires_in":false}');
        });
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $http = new ClientHttp($psr, $factory, $factory);
        $provider = new OidcProvider('https://id.test', 'public', $http, $clock);
        $validate = new ReflectionMethod($provider, 'validate');
        foreach ([['issuer' => 'https://other.test'],['issuer' => 'https://id.test','token_endpoint' => []]] as $doc) {
            try {
                $validate->invoke($provider, (object) $doc);
                self::fail('Expected invalid cached metadata');
            } catch (ExternalAuthError $e) {
                self::assertTrue($e->upstream);
            }
        }
        $keys = new ReflectionMethod(\Udibo\OAuth2\Identity\ExternalIdTokens::class, 'keys');
        $target = (new ReflectionProperty($provider, 'tokens'))->getValue($provider);
        self::assertSame([], $keys->invoke($target, [false,(object) ['k' => 'symmetric']]));
        try {
            $keys->invoke($target, new stdClass());
            self::fail('Expected invalid cached key set');
        } catch (ExternalAuthError $e) {
            self::assertTrue($e->upstream);
        }
        $this->expectException(ExternalAuthError::class);
        $provider->fetchProfile(new ExternalProfileInput(new Secret('code'), 'https://app.test/callback', new Secret(str_repeat('a', 43)), new Secret('nonce')));
    }
}
