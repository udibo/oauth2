<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\{AuthenticationContext,AuthorizationCode,ClientRegistration,DefaultTokenPolicy,DeviceAuthorization,ErrorCode,ExtensionGrant,GrantType,OAuth2Error,RefreshToken,Scope,Secret,Token,User};
use Udibo\OAuth2\Server\{AuthenticationOutcome,AuthorizationCodeGrant,AuthorizationServer,Endpoint,ExtensionGrantInterface,JwtTokenGenerator,RefreshTokenGrant,ServerServices,SigningKeys,TokenExchangeGrant};
use Udibo\OAuth2\Store\{AuthorizationCodeServiceInterface,AuthorizationCodeTokenStoreInterface,Claimed,DeviceAuthorizationServiceInterface,DeviceCodeTokenStoreInterface,Exchanged,MemoryClientService,MemoryTokenStore,MemoryUserService,Refused,TokenStoreInterface};
use Udibo\OAuth2\Testing\ManualClock;

final class ServerAdapterTest extends TestCase
{
    private ManualClock $clock;
    private MemoryClientService $clients;
    private ClientRegistration $client;
    private User $user;
    private MemoryTokenStore $tokens;
    private Psr17Factory $http;
    private const ISSUER = 'https://issuer.example/app';

    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@1700000000'));
        $this->http = new Psr17Factory();
        $users = new MemoryUserService();
        $this->clients = new MemoryClientService($users);
        $this->client = new ClientRegistration('app', GrantType::cases(), ['https://app.example/return']);
        $this->clients->add($this->client, new Secret('test-only'));
        $this->user = new User('alice', 'alice');
        $users->add($this->user, new Secret('test-only'));
        $this->tokens = new MemoryTokenStore($this->clients, $users, $this->clock);
    }

    private function services(...$args): ServerServices
    {
        $tokens = $args['tokens'] ?? $this->tokens;
        unset($args['tokens']);
        return new ServerServices(self::ISSUER, $this->clients, $tokens, $this->clock, ...$args);
    }

    private function post(ServerServices $services, array $fields, string $path = '/token', ?Psr\Log\LoggerInterface $logger = null): array
    {
        $server = new AuthorizationServer($services, $this->http, $this->http, logger: $logger);
        $request = new ServerRequest('POST', self::ISSUER . $path, ['Content-Type' => 'application/x-www-form-urlencoded'], http_build_query($fields + ['client_id' => 'app','client_secret' => 'test-only']));
        $response = $server->handle($request);
        return [$response->getStatusCode(),json_decode((string) $response->getBody())];
    }

    public static function outcomes(): iterable
    {
        foreach (Yaml::parseFile('../spec/exchange.yaml')['outcomes'] as $row) {
            foreach ($row['grants'] as $grant => $expected) {
                yield $grant . ' ' . $row['outcome'] => [$grant,$row['outcome'],$expected,false];
                if ($expected['replay_check'] === 'lost_consume') {
                    yield $grant . ' lost ' . $row['outcome'] => [$grant,$row['outcome'],$expected,true];
                }
            }
        }
    }

    #[DataProvider('outcomes')]
    public function testStoreOutcome(string $grant, string $outcome, array $expected, bool $lost): void
    {
        $device = $grant === 'device_code';
        $type = $device ? GrantType::DeviceCode : GrantType::AuthorizationCode;
        $store = $this->createMock($device ? DeviceCodeTokenStoreInterface::class : AuthorizationCodeTokenStoreInterface::class);
        $pending = $this->createMock($device ? DeviceAuthorizationServiceInterface::class : AuthorizationCodeServiceInterface::class);
        $expiry = $this->clock->now()->modify('+2 minutes');
        $raw = new Secret('presented');
        $auth = new AuthenticationContext($this->clock->now());
        if ($device) {
            $record = new DeviceAuthorization($raw, new Secret('user'), $expiry, $this->client, 5, authorized: true, user: $this->user);
            $pending->expects(self::once())->method('getByDeviceCode')->willReturn($record);
            $pending->expects(self::once())->method('updateLastPolled')->willReturn($record);
            $services = $this->services(tokens: $store, devices: $pending);
        } else {
            $code = new AuthorizationCode($raw, $expiry, $this->client, $this->user, new Scope('openid read'), authenticationContext: $auth);
            $pending->expects(self::once())->method('get')->willReturn($code);
            $store->expects(($lost || $expected['replay_check'] === true) ? self::once() : self::never())->method('revokeCode')->willReturn(true);
            $calls = 0;
            $services = $this->services(
                tokens: $store,
                authorizationCode: new AuthorizationCodeGrant($pending, fn() => $this->user, static fn() => true, false),
                keys: new SigningKeys([self::key()]),
                claims: static function () use (&$calls) {
                    if (++$calls > 1) {
                        throw new RuntimeException('Repeated claims lookup');
                    }
                    return new stdClass();
                },
            );
        }
        $pending->expects($expected['consume'] ? self::once() : self::never())->method('revoke')->willReturn(!$lost);
        $error = new OAuth2Error(str_contains($outcome, 'server_error') ? ErrorCode::ServerError : ErrorCode::InvalidScope);
        $store->expects(self::once())->method($device ? 'exchangeDeviceCode' : 'exchangeCode')->willReturnCallback(static function ($value, $record, $token) use ($outcome, $error, $auth, $device) {
            self::assertSame('presented', $value);
            return match ($outcome) {
                'exchanged' => new Exchanged($device ? $token : new Token($token->accessToken, $token->client, $token->user, $token->accessTokenExpiresAt, new Scope('read openid'), authenticationContext: clone $auth)),
                'claimed' => Claimed::AlreadyUsed,
                'refused','refused_server_error' => new Refused($error),
                'failed_client_error','failed_server_error' => throw $error,
                'failed_other' => throw new RuntimeException('private detail', previous: $error),
            };
        });
        [$status,$answer] = $this->post($services, ['grant_type' => $type->value,($device ? 'device_code' : 'code') => 'presented']);
        $want = $expected['error'] === 'store' ? $error->error->value : $expected['error'];
        self::assertSame($want, $answer->error ?? null);
        self::assertSame($want === null ? 200 : ($want === 'server_error' ? 500 : 400), $status);
        self::assertSame($want === null, isset($answer->access_token));
        if (!$device) {
            self::assertSame(1, $calls);
        }
    }

    private static function key(): stdClass
    {
        return json_decode(file_get_contents('../conformance/vectors/jws.json'), flags: JSON_THROW_ON_ERROR)->keys->{'es256-a'};
    }

    public function testEndpointMounts(): void
    {
        $services = $this->services();
        $server = new AuthorizationServer(static fn() => $services, $this->http, $this->http);
        $rows = Yaml::parseFile('../spec/endpoints.yaml')['endpoints'];
        self::assertCount(count($rows), Endpoint::cases());
        foreach ($rows as $row) {
            $endpoint = Endpoint::from($row['path']);
            self::assertSame($row['methods'], $endpoint->methods());
            $request = new ServerRequest('PATCH', $services->endpoints[$row['path']]);
            foreach ([$server,$server->endpoint($endpoint)] as $handler) {
                $response = $handler->handle($request);
                self::assertSame(405, $response->getStatusCode());
                self::assertSame(implode(', ', $row['methods']), $response->getHeaderLine('Allow'));
            }
        }
        $override = 'https://other.example/oauth/access';
        $custom = $this->services(endpoints: ['/token' => $override,'/device_authorization' => 'https://other.example/device'], verificationUri: 'https://example.org/device');
        $handler = new AuthorizationServer($custom, $this->http, $this->http);
        self::assertSame(405, $handler->handle(new ServerRequest('GET', $override))->getStatusCode());
        self::assertSame(404, $handler->handle(new ServerRequest('GET', self::ISSUER . '/token'))->getStatusCode());
        $data = $handler->handle(new ServerRequest('GET', 'https://issuer.example/.well-known/oauth-authorization-server/app'));
        self::assertSame('https://other.example/device', json_decode((string) $data->getBody())->device_authorization_endpoint);
        self::assertSame($override, json_decode((string) $data->getBody())->token_endpoint);
    }

    public function testConfigurationRefusals(): void
    {
        $key = self::key();
        $keys = new SigningKeys([$key]);
        $extension = $this->createStub(ExtensionGrantInterface::class);
        $extension->method('type')->willReturn(new ExtensionGrant('urn:example:custom'));
        foreach ([
            fn() => new AuthorizationServer($this->services(), $this->http, $this->http, maxRequestBodyBytes: 0),
            fn() => new TokenExchangeGrant(9),
            fn() => new RefreshTokenGrant(NAN),
            fn() => $this->services(extensions: [$extension,$extension]),
            fn() => $this->services(resources: ['relative']),
            fn() => $this->services(endpoints: ['unknown' => 'https://example.org/token']),
            fn() => $this->services(endpoints: ['/token' => self::ISSUER . '/authorize']),
            fn() => $this->services(tokens: $this->createStub(TokenStoreInterface::class), refreshToken: new RefreshTokenGrant()),
            fn() => new SigningKeys([]),
            fn() => new SigningKeys([$key,$key]),
            fn() => new SigningKeys([new stdClass()]),
            fn() => new JwtTokenGenerator('', 'audience', $keys, $this->clock),
            fn() => $keys->sign(new stdClass(), algorithm: 'unsupported'),
        ] as $i => $build) {
            try {
                $build();
                self::fail("Invalid configuration $i accepted");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        self::assertNull($keys->logoutHint('bad', $this->clock, self::ISSUER));
        self::assertNull($keys->logoutHint($keys->sign(new stdClass(), 'at+jwt')->expose(), $this->clock, self::ISSUER));
        $key->kid = 'rotated';
        $current = new SigningKeys([$key], $keys->publicKeys());
        self::assertNull($current->logoutHint($keys->sign(new stdClass())->expose(), $this->clock, self::ISSUER));
    }
    public function testRefreshCallbacksAreIsolated(): void
    {
        $logger = $this->createMock(Psr\Log\LoggerInterface::class);
        $logger->expects(self::exactly(2))->method('error')->willThrowException(new RuntimeException('unavailable'));
        $events = [];
        $observer = static function ($record, $revoked = null) use (&$events) {
            $events[] = $revoked;
            throw new RuntimeException('failed observer');
        };
        $services = $this->services(
            refreshToken: new RefreshTokenGrant(1, $observer, $observer),
            policy: new DefaultTokenPolicy($this->clock, refreshTokenLifetimeSeconds: 30, refreshTokenMaxLifetimeSeconds: 30),
        );
        foreach (['replay','explicit'] as $family) {
            $record = new RefreshToken(new Token(new Secret($family . '-access'), $this->client, $this->user), new Secret($family), familyId: $family, familyCreatedAt: $this->clock->now());
            $this->tokens->saveRefreshToken($record);
            $fields = ['grant_type' => 'refresh_token','refresh_token' => $family];
            [$status,$initial] = $this->post($services, $fields);
            self::assertSame(200, $status);
            self::assertSame(30, $initial->expires_in);
            self::assertSame(400, $this->post($services, $fields)[0]);
            self::assertTrue($this->tokens->hasLiveRefreshToken($family));
            $this->clock->advance(2);
            if ($family === 'replay') {
                [$status,$body] = $this->post($services, $fields, logger: $logger);
                self::assertSame('invalid_grant', $body->error);
            } else {
                self::assertSame(200, $this->post($services, ['token' => $family], '/revoke', $logger)[0]);
            }
            self::assertFalse($this->tokens->hasLiveRefreshToken($family));
        }
        self::assertSame([null,true], $events);
    }

    public function testDelegationPolicyAndAudit(): void
    {
        $type = 'urn:ietf:params:oauth:token-type:access_token';
        $fields = ['grant_type' => GrantType::TokenExchange->value,'subject_token_type' => $type,'subject_token' => 'subject','actor_token' => 'actor','actor_token_type' => $type,'scope' => 'read'];
        $users = $this->tokens;
        $expiry = $this->clock->now()->modify('+20 seconds');
        $users->save(new Token(new Secret('actor'), $this->client, scope: new Scope('read')));
        $audit = [];
        $grant = new TokenExchangeGrant(
            mayAct: static fn($client, $subject, $actor, $scope, $resource, $other) => $other->accessToken->matches('actor'),
            impersonate: static fn() => true,
            onExchange: static function ($client, $actor, $failure) use (&$audit) {
                $audit[] = [$actor?->sub,$failure];
            },
        );
        $services = $this->services(tokenExchange: $grant);
        foreach (['broken',(object) ['client_id' => 'outside'],(object) ['sub' => 'app','client_id' => 'app','iss' => self::ISSUER]] as $i => $claim) {
            $fields['subject_token'] = 'subject' . $i;
            $users->save(new Token(new Secret('subject' . $i), $this->client, $this->user, $expiry, new Scope('read write'), claims: (object) ['may_act' => $claim], authenticationContext: new AuthenticationContext($this->clock->now())));
            [$status,$body] = $this->post($services, $fields);
            self::assertSame($i === 2 ? 200 : 400, $status);
        }
        self::assertSame(20, $body->expires_in);
        self::assertNotNull($users->getToken($body->access_token)->authenticationContext);
        self::assertSame([['app',ErrorCode::InvalidGrant],['app',ErrorCode::InvalidGrant],[null,null]], $audit);
        $deny = $this->services(tokenExchange: new TokenExchangeGrant(mayAct: static fn() => false));
        self::assertSame(400, $this->post($deny, $fields)[0]);
    }

    public function testFreshSignInAndStoreBoundaries(): void
    {
        $codes = $this->tokens->authorizationCodes();
        $grant = new AuthorizationCodeGrant(
            $codes,
            fn() => $this->user,
            static fn() => true,
            false,
            fn() => new AuthenticationOutcome(new AuthenticationContext($this->clock->now()), true),
        );
        $services = $this->services(authorizationCode: $grant, scopes: new Scope('read'));
        $server = new AuthorizationServer($services, $this->http, $this->http);
        $response = $server->handle(new ServerRequest('GET', self::ISSUER . '/authorize?prompt=login&max_age=0&client_id=app&response_type=code&state=0'));
        self::assertStringContainsString('code=', $response->getHeaderLine('Location'));
        $request = new ServerRequest('POST', self::ISSUER . '/token', ['Content-Type' => 'application/x-www-form-urlencoded'], str_repeat('a', 65537));
        self::assertSame(413, $server->handle($request)->getStatusCode());
        $device = $this->services(devices: $this->tokens->devices(), scopes: new Scope('read'));
        foreach (["\n",'write'] as $scope) {
            self::assertSame('invalid_scope', $this->post($device, ['scope' => $scope], '/device_authorization')[1]->error);
        }
    }

    public function testExtensionReceivesOrderedPairsAndNoClientSecret(): void
    {
        $grant = new ExtensionGrant('urn:example:reports');
        $this->clients->add(new ClientRegistration('reports', [$grant]), new Secret('test-only'));
        $custom = $this->createMock(ExtensionGrantInterface::class);
        $custom->method('type')->willReturn($grant);
        $custom->method('singletonParameters')->willReturn(['ticket']);
        $custom->method('issuedTokenType')->willReturn('urn:example:access');
        $custom->method('issuesIdToken')->willReturn(false);
        $custom->expects(self::once())->method('authorize')->willReturnCallback(static function ($client, $pairs) {
            self::assertSame([['ui.tag','0'],['ui.tag','1']], array_slice($pairs, -2));
            self::assertNotContains('client_secret', array_column($pairs, 0));
            return null;
        });
        $services = $this->services(extensions: [$custom]);
        $handler = new AuthorizationServer($services, $this->http, $this->http);
        $raw = 'client_id=reports&client_secret=test-only&grant_type=urn:example:reports&ui.tag=0&ui.tag=1';
        foreach (['&ticket=0&ticket=1','&client_id=second',''] as $suffix) {
            $answer = $handler->handle(new ServerRequest('POST', self::ISSUER . '/token', ['Content-Type' => 'application/x-www-form-urlencoded'], $raw . $suffix));
            self::assertSame($suffix === '' ? 200 : 400, $answer->getStatusCode());
        }
        self::assertSame('urn:example:access', json_decode((string) $answer->getBody())->issued_token_type);
    }

    public function testSizeRefusalPrecedesCodeExchange(): void
    {
        $store = $this->createMock(AuthorizationCodeTokenStoreInterface::class);
        $store->expects(self::never())->method('exchangeCode');
        $codes = $this->createStub(AuthorizationCodeServiceInterface::class);
        $codes->method('get')->willReturnCallback(fn($raw) => new AuthorizationCode(new Secret($raw), $this->clock->now()->modify('+1 minute'), $this->client, $this->user, new Scope('openid')));
        $keys = new SigningKeys([self::key()]);
        $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, false);
        $services = $this->services(tokens: $store, authorizationCode: $grant, keys: $keys, claims: static fn() => (object) ['profile' => str_repeat('a', 4000)]);
        self::assertSame(500, $this->post($services, ['grant_type' => 'authorization_code','code' => 'issued'])[0]);
        $jwt = new JwtTokenGenerator(self::ISSUER, str_repeat('a', 8000), $keys, $this->clock);
        $services = $this->services(tokens: $store, authorizationCode: $grant, generator: $jwt);
        self::assertSame(500, $this->post($services, ['grant_type' => 'authorization_code','code' => 'issued'])[0]);
    }
    public function testUserInfoClaimsFailuresStayPrivate(): void
    {
        $dpop = new Udibo\OAuth2\Resource\DpopVerifier($this->clock, new Udibo\OAuth2\Store\MemoryDpopReplayStore($this->clock));
        $services = $this->services(keys: new SigningKeys([self::key()]), dpop: $dpop, claims: static fn() => throw new RuntimeException('private profile failure'));
        $server = new AuthorizationServer($services, $this->http, $this->http);
        $metadata = $server->handle(new ServerRequest('GET', self::ISSUER . '/.well-known/openid-configuration'));
        self::assertSame(['ES256'], json_decode((string) $metadata->getBody())->dpop_signing_alg_values_supported);
        foreach (['machine' => null,'person' => $this->user] as $value => $user) {
            $this->tokens->save(new Token(new Secret($value), $this->client, $user, scope: new Scope('openid')));
            $answer = $server->handle(new ServerRequest('GET', self::ISSUER . '/userinfo', ['Authorization' => 'Bearer ' . $value]));
            self::assertSame($user === null ? 401 : 500, $answer->getStatusCode());
            self::assertStringNotContainsString('private profile failure', (string) $answer->getBody());
        }
        $disabled = new AuthorizationServer($this->services(), $this->http, $this->http);
        foreach (['/userinfo','/.well-known/openid-configuration'] as $path) {
            self::assertSame(404, $disabled->handle(new ServerRequest('GET', self::ISSUER . $path))->getStatusCode());
        }
    }

    public function testInvalidGeneratorOrClientAdapterCannotIssue(): void
    {
        $generator = $this->createMock(Udibo\OAuth2\TokenGeneratorInterface::class);
        $generator->expects(self::once())->method('generateAccessToken')->willReturn(new Secret(''));
        $services = $this->services(clientCredentials: true, generator: $generator);
        self::assertSame(500, $this->post($services, ['grant_type' => 'client_credentials'])[0]);
        $server = new AuthorizationServer($services, $this->http, $this->http);
        $request = new ServerRequest('POST', self::ISSUER . '/token', ['Content-Type' => 'application/x-www-form-urlencoded','Authorization' => 'Basic invalid'], 'grant_type=client_credentials');
        self::assertSame(401, $server->handle($request)->getStatusCode());
        $bad = $this->createStub(Psr\Http\Message\StreamInterface::class);
        $bad->method('read')->willReturn('');
        $bad->method('eof')->willReturn(false);
        self::assertSame(400, $server->handle($request->withBody($bad))->getStatusCode());
        $inactive = $this->post($services, ['token' => Secret::PLACEHOLDER], '/introspect');
        self::assertFalse($inactive[1]->active);
        $this->tokens->save(new Token(new Secret('local'), $this->client));
        $private = $this->services(canIntrospect: static fn() => false);
        self::assertFalse($this->post($private, ['token' => 'local'], '/introspect')[1]->active);
    }

    public function testGrantStorageRefusesLostDelegation(): void
    {
        $store = $this->createMock(TokenStoreInterface::class);
        $subject = new Token(new Secret('subject'), $this->client, $this->user);
        $stripped = new Token(new Secret('saved'), $this->client, $this->user);
        $store->expects(self::exactly(2))->method('getToken')->willReturn($subject, $stripped);
        $store->expects(self::once())->method('save')->willReturn($stripped);
        $store->expects(self::once())->method('revoke')->willReturn(true);
        $services = $this->services(tokens: $store, tokenExchange: new TokenExchangeGrant());
        $fields = ['grant_type' => GrantType::TokenExchange->value,'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token','subject_token' => 'subject'];
        self::assertSame(500, $this->post($services, $fields)[0]);
    }
}
