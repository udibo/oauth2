<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\{AuthenticationContext,AuthorizationCode,ClientRegistration,DefaultTokenPolicy,DeviceAuthorization,DeviceAuthorizationKey,ErrorCode,ExtensionGrant,GrantType,OAuth2Error,RefreshToken,Scope,ScopeDecision,Secret,Token,TokenGeneratorInterface,TokenPolicyInterface,User};
use Udibo\OAuth2\Server\{AuthenticationOutcome,AuthorizationCodeGrant,AuthorizationServer,ClientTokenSizes,Endpoint,ExtensionGrantInterface,JwtTokenGenerator,RefreshTokenGrant,ServerServices,SigningKeys,TokenExchangeGrant};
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
    private const VERIFIER = 'abcdefghijklmnopqrstuvwxyz0123456789abcdefg';

    private static function challenge(): string
    {
        return Udibo\OAuth2\Pkce::challenge(new Secret(self::VERIFIER));
    }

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

    public function testAnIntrospectionClaimsHookCannotGiveAScopeToATokenWithoutOne(): void
    {
        $services = $this->services(clientCredentials: true, introspectionClaims: static fn(Token $token): stdClass => (object) ['scope' => 'admin', 'plan' => 'pro']);
        [, $issued] = $this->post($services, ['grant_type' => 'client_credentials']);
        [, $answer] = $this->post($services, ['token' => $issued->access_token], '/introspect');
        self::assertTrue($answer->active);
        self::assertSame('pro', $answer->plan);
        self::assertObjectNotHasProperty('scope', $answer);
    }

    /** @param \Closure():ScopeDecision|Scope $afterApproval */
    private function devicePolicy(int $calls, \Closure $afterApproval): TokenPolicyInterface
    {
        $policy = $this->createMock(TokenPolicyInterface::class);
        $preapproved = false;
        $policy->expects(self::exactly($calls))->method('acceptedScope')->willReturnCallback(function ($client, $user, $scope) use (&$preapproved, $afterApproval) {
            self::assertSame($this->client, $client);
            self::assertSame('read write', (string) $scope);
            if ($user === null) {
                self::assertFalse($preapproved);
                $preapproved = true;
                return ScopeDecision::Accept;
            }
            self::assertTrue($preapproved);
            self::assertSame($this->user, $user);
            return $afterApproval();
        });
        $policy->method('accessTokenExpiresAt')->willReturn(null);
        $policy->method('refreshTokenExpiresAt')->willReturn(null);
        $policy->method('refreshTokenFamilyExpiresAt')->willReturn(null);
        return $policy;
    }

    private function approveDevice(ServerServices $services, DeviceAuthorizationServiceInterface $devices): stdClass
    {
        [$status,$issued] = $this->post($services, ['scope' => 'read write'], '/device_authorization');
        self::assertSame(200, $status);
        self::assertInstanceOf(stdClass::class, $issued);
        self::assertObjectHasProperty('device_code', $issued);
        self::assertObjectHasProperty('user_code', $issued);
        $devices->approve(DeviceAuthorizationKey::user($issued->user_code), $this->user);
        return $issued;
    }

    public static function outcomes(): iterable
    {
        foreach (Yaml::parseFile('../spec/exchange.yaml')['outcomes'] as $row) {
            foreach ($row['grants'] as $grant => $expected) {
                yield $grant . ' ' . $row['outcome'] => [$grant,$row['outcome'],$expected,false];
                if ($row['outcome'] === 'failed_other') {
                    yield "$grant committed before failure" => [$grant,$row['outcome'],$expected,false,true];
                }
                if ($expected['replay_check'] === 'lost_consume') {
                    yield $grant . ' lost ' . $row['outcome'] => [$grant,$row['outcome'],$expected,true];
                }
            }
        }
    }

    #[DataProvider('outcomes')]
    public function testStoreOutcome(string $grant, string $outcome, array $expected, bool $lost, bool $committed = false): void
    {
        $device = $grant === 'device_code';
        $type = $device ? GrantType::DeviceCode : GrantType::AuthorizationCode;
        $store = $this->createMock($device ? DeviceCodeTokenStoreInterface::class : AuthorizationCodeTokenStoreInterface::class);
        $pending = $this->createMock($device ? DeviceAuthorizationServiceInterface::class : AuthorizationCodeServiceInterface::class);
        $expiry = $this->clock->now()->modify('+2 minutes');
        $raw = new Secret('presented');
        $attempts = in_array($outcome, ['failed_server_error','refused_server_error','failed_other'], true) ? 2 : 1;
        $auth = new AuthenticationContext($this->clock->now());
        if ($device) {
            $record = new DeviceAuthorization($raw, new Secret('user'), $expiry, $this->client, 5, authorized: true, user: $this->user);
            $polls = $attempts === 2 ? 3 : 1;
            $pending->expects(self::exactly($polls))->method('getByDeviceCode')->willReturnCallback(static function () use (&$record) {
                return $record;
            });
            $pending->expects(self::exactly($polls))->method('updateLastPolled')->willReturnCallback(function ($key, $interval) use (&$record, $raw, $expiry) {
                return $record = new DeviceAuthorization($raw, new Secret('user'), $expiry, $this->client, $interval, authorized: true, user: $this->user, lastPolled: $this->clock->now());
            });
            $services = $this->services(tokens: $store, devices: $pending);
        } else {
            $code = new AuthorizationCode($raw, $expiry, $this->client, $this->user, new Scope('openid read'), nonce: 'request', authenticationContext: $auth);
            $pending->expects(self::exactly($attempts))->method('get')->willReturn($code);
            $store->expects(($lost || $committed || $expected['replay_check'] === true) ? self::once() : self::never())->method('revokeCode')->willReturn(true);
            $calls = 0;
            $services = $this->services(
                tokens: $store,
                authorizationCode: new AuthorizationCodeGrant($pending, fn() => $this->user, static fn() => true, false),
                keys: new SigningKeys([self::key()]),
                claims: static function () use (&$calls, $attempts) {
                    if (++$calls > $attempts) {
                        throw new RuntimeException('Repeated claims lookup');
                    }
                    return new stdClass();
                },
            );
        }
        $pending->expects($expected['consume'] ? self::once() : self::never())->method('revoke')->willReturn(!$lost);
        $error = new OAuth2Error(str_contains($outcome, 'server_error') ? ErrorCode::ServerError : ErrorCode::InvalidScope);
        $tried = false;
        $store->expects(self::exactly($attempts))->method($device ? 'exchangeDeviceCode' : 'exchangeCode')->willReturnCallback(static function ($value, $record, $token) use ($outcome, $error, $auth, $device, &$tried, $committed) {
            self::assertSame('presented', $value);
            if ($tried) {
                return $committed ? Claimed::AlreadyUsed : new Exchanged($token);
            }
            $tried = true;
            return match ($outcome) {
                'exchanged' => new Exchanged($device ? $token : new Token($token->accessToken, $token->client, $token->user, $token->accessTokenExpiresAt, new Scope('read openid'), nonce: $token->nonce, authenticationContext: clone $auth)),
                'claimed' => Claimed::AlreadyUsed,
                'refused','refused_server_error' => new Refused($error),
                'failed_client_error','failed_server_error' => throw $error,
                'failed_other' => throw new RuntimeException('private detail', previous: $error),
            };
        });
        $fields = ['grant_type' => $type->value,($device ? 'device_code' : 'code') => 'presented'];
        [$status,$answer] = $this->post($services, $fields);
        $want = $expected['error'] === 'store' ? $error->error->value : $expected['error'];
        self::assertSame($want, $answer->error ?? null);
        self::assertSame($want === null ? 200 : ($want === 'server_error' ? 500 : 400), $status);
        self::assertSame($want === null, isset($answer->access_token));
        if (isset($expected['description'])) {
            self::assertSame($expected['description'], $answer->error_description);
        }
        self::assertStringNotContainsString('private detail', json_encode($answer, JSON_THROW_ON_ERROR));
        if ($attempts === 2) {
            if ($device) {
                [$status,$answer] = $this->post($services, $fields);
                self::assertSame(400, $status);
                self::assertSame('slow_down', $answer->error);
                $this->clock->advance(10);
            }
            [$status,$answer] = $this->post($services, $fields);
            self::assertSame($committed ? 400 : 200, $status);
            self::assertSame(!$committed, isset($answer->access_token));
            self::assertSame($committed ? 'invalid_grant' : null, $answer->error ?? null);
        }
        if (!$device) {
            self::assertSame($attempts, $calls);
        }
    }

    public static function deviceScopePolicyFailures(): iterable
    {
        yield 'user policy rejects scope' => [ScopeDecision::Reject];
        yield 'user policy widens scope' => [new Scope('read write admin')];
    }

    #[DataProvider('deviceScopePolicyFailures')]
    public function testDeviceScopePolicyFailureConsumesAuthorization(ScopeDecision|Scope $decision): void
    {
        $policy = $this->devicePolicy(2, static fn(): ScopeDecision|Scope => $decision);
        $generator = $this->createMock(TokenGeneratorInterface::class);
        $generator->expects(self::never())->method('generateAccessToken');
        $generator->expects(self::never())->method('generateRefreshToken');
        $devices = $this->tokens->devices();
        $services = $this->services(
            refreshToken: new RefreshTokenGrant(),
            generator: $generator,
            policy: $policy,
            devices: $devices,
        );
        $issued = $this->approveDevice($services, $devices);

        [$status,$answer] = $this->post($services, ['grant_type' => GrantType::DeviceCode->value,'device_code' => $issued->device_code]);

        self::assertSame(400, $status);
        self::assertSame('invalid_scope', $answer->error);
        self::assertObjectNotHasProperty('access_token', $answer);
        self::assertObjectNotHasProperty('refresh_token', $answer);
        self::assertNull($devices->getByDeviceCode($issued->device_code));
    }

    public function testDeviceScopePolicyCanNarrowAuthorization(): void
    {
        $policy = $this->devicePolicy(2, static fn(): Scope => new Scope('read'));
        $devices = $this->tokens->devices();
        $services = $this->services(refreshToken: new RefreshTokenGrant(), policy: $policy, devices: $devices);
        $issued = $this->approveDevice($services, $devices);

        [$status,$answer] = $this->post($services, ['grant_type' => GrantType::DeviceCode->value,'device_code' => $issued->device_code]);

        self::assertSame(200, $status);
        self::assertSame('read', $answer->scope);
        $access = $this->tokens->getToken($answer->access_token);
        $refresh = $this->tokens->getRefreshToken($answer->refresh_token);
        self::assertSame(['read'], $access?->scope?->tokens);
        self::assertSame(['read'], $refresh?->token->scope?->tokens);
        self::assertNull($devices->getByDeviceCode($issued->device_code));
    }

    public function testDeviceScopePolicyFailureRemainsRetryable(): void
    {
        $attempts = 0;
        $policy = $this->devicePolicy(3, static function () use (&$attempts): Scope {
            if (++$attempts === 1) {
                throw new RuntimeException('temporary policy failure');
            }
            return new Scope('read');
        });
        $devices = $this->tokens->devices();
        $services = $this->services(refreshToken: new RefreshTokenGrant(), policy: $policy, devices: $devices);
        $issued = $this->approveDevice($services, $devices);
        $fields = ['grant_type' => GrantType::DeviceCode->value,'device_code' => $issued->device_code];

        [$status,$answer] = $this->post($services, $fields);
        self::assertSame(500, $status);
        self::assertSame('server_error', $answer->error);
        self::assertObjectNotHasProperty('access_token', $answer);
        self::assertNotNull($devices->getByDeviceCode($issued->device_code));

        $this->clock->advance(5);
        [$status,$answer] = $this->post($services, $fields);
        self::assertSame(200, $status);
        self::assertSame('read', $answer->scope);
        self::assertNull($devices->getByDeviceCode($issued->device_code));
    }

    public function testIssuerPathWithOAuthMetadataOnly(): void
    {
        $services = $this->services();
        $server = new AuthorizationServer($services, $this->http, $this->http);
        $transport = new Udibo\OAuth2\Testing\InProcessIssuer(self::ISSUER, $server, $this->http, $services->endpoints);
        $client = new Udibo\OAuth2\Client\ClientHttp($transport, $this->http, $this->http);
        self::assertSame(self::ISSUER, $client->discover(self::ISSUER)->issuer);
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

    public function testAHostEndingInADotReachesNoServiceResolver(): void
    {
        $resolved = 0;
        $services = $this->services();
        $server = new AuthorizationServer(static function () use (&$resolved, $services) {
            $resolved++;
            return $services;
        }, $this->http, $this->http);
        $url = 'https://issuer.example/.well-known/oauth-authorization-server/app';
        foreach (['issuer.example.','issuer.example.:8443'] as $host) {
            $response = $server->handle(new ServerRequest('GET', str_replace('issuer.example', $host, $url)));
            self::assertSame(400, $response->getStatusCode());
            self::assertSame('invalid_request', json_decode((string) $response->getBody())->error);
            self::assertSame(400, $server->handle(new ServerRequest('GET', $url, ['Host' => $host]))->getStatusCode());
            self::assertSame(400, $server->handle(new ServerRequest('GET', parse_url($url, PHP_URL_PATH), ['Host' => $host]))->getStatusCode());
        }
        foreach (['issuer.example%2E','issuer.example.:80a',['issuer.example.','other.example']] as $host) {
            self::assertSame(400, $server->handle(new ServerRequest('GET', $url, ['Host' => $host]))->getStatusCode());
        }
        self::assertSame(400, $server->handle(new ServerRequest('GET', str_replace('issuer.example', 'issuer.example.', $url), ['Host' => 'backend:8080']))->getStatusCode());
        self::assertSame(0, $resolved);
        self::assertSame(200, $server->handle(new ServerRequest('GET', $url))->getStatusCode());
        self::assertSame(1, $resolved);
    }

    public function testAProxiedRequestWhosePortOrHostDiffersFromItsHostHeaderIsServed(): void
    {
        $server = new AuthorizationServer($this->services(), $this->http, $this->http);
        $path = '/.well-known/oauth-authorization-server/app';
        foreach (['http://issuer.example:8080' => 'issuer.example','https://issuer.example:80' => 'issuer.example','https://issuer.example' => 'backend:8080'] as $origin => $host) {
            self::assertSame(200, $server->handle(new ServerRequest('GET', $origin . $path, ['Host' => $host]))->getStatusCode());
        }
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
            fn() => $this->services(maxIdTokenBytes: 0),
            fn() => new JwtTokenGenerator(self::ISSUER, 'aud', $keys, $this->clock, maxTokenBytes: 0),
            fn() => ClientTokenSizes::check($this->client, $keys, self::ISSUER, maxAccessTokenBytes: -1),
            fn() => new Udibo\OAuth2\Server\TokenSize(Udibo\OAuth2\SigningAlgorithm::ES256, 0),
            fn() => new RefreshTokenGrant(NAN),
            fn() => new RefreshTokenGrant(issueFor: [GrantType::ClientCredentials]),
            fn() => new RefreshTokenGrant(issueFor: [GrantType::DeviceCode,GrantType::DeviceCode]),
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
    public function testGrantConfiguration(): void
    {
        $onlyRotation = $this->services(refreshToken: new RefreshTokenGrant(issueFor: []));
        foreach (GrantType::cases() as $type) {
            self::assertSame($type === GrantType::RefreshToken, $onlyRotation->grantSettings($type)->allowRefreshToken);
        }
        $grant = GrantType::DeviceCode;
        $refresh = new RefreshTokenGrant(issueFor: [&$grant]);
        $services = $this->services(refreshToken: $refresh);
        $grant = GrantType::Password;
        self::assertSame($this->clock, $services->grantSettings($grant)->clock);
        self::assertFalse($services->grantSettings($grant)->allowRefreshToken);
        self::assertTrue($services->grantSettings(GrantType::DeviceCode)->allowRefreshToken);
        self::assertTrue($services->grantSettings(GrantType::RefreshToken)->allowRefreshToken);
        self::assertFalse($services->grantSettings(new ExtensionGrant('urn:example:custom'))->allowRefreshToken);
        self::assertFalse($this->services()->grantSettings(GrantType::AuthorizationCode)->allowRefreshToken);
    }

    public function testSingleReadClientAuthentication(): void
    {
        $request = new ServerRequest('POST', self::ISSUER . '/token', ['Content-Type' => 'application/x-www-form-urlencoded'], 'client_id=app&client_secret=test-only&ui.tag=a&ui.tag=b');
        $result = Udibo\OAuth2\Server\AuthenticatedClient::fromRequest($request, $this->clients);
        self::assertSame($this->client, $result->client);
        self::assertSame(Udibo\OAuth2\Client\ClientAuthentication::Post, $result->method);
        $other = $request->withHeader('Authorization', 'Other ignored');
        self::assertSame($this->client, Udibo\OAuth2\Server\AuthenticatedClient::fromRequest($other, $this->clients)->client);
        $basic = 'Basic ' . base64_encode('app:test-only');
        $mismatch = $request->withHeader('Authorization', $basic)->withBody($this->http->createStream('client_id='));
        $multiple = $request->withBody($this->http->createStream('client_id=app&client_secret=test-only&client_assertion=x'));
        foreach ([[$request, 1],[$mismatch, 1024],[$multiple, 1024]] as [$input,$limit]) {
            try {
                Udibo\OAuth2\Server\AuthenticatedClient::fromRequest($input, $this->clients, $limit);
                self::fail();
            } catch (OAuth2Error $error) {
                self::assertSame(ErrorCode::InvalidRequest, $error->error);
            }
        }
        $this->expectException(InvalidArgumentException::class);
        Udibo\OAuth2\Server\AuthenticatedClient::fromRequest($request, $this->clients, 0);
    }

    public function testCodeStoreLosesThumbprint(): void
    {
        $codes = $this->createMock(AuthorizationCodeServiceInterface::class);
        $expires = $this->clock->now()->modify('+1 minute');
        $codes->method('generateCode')->willReturn(new Secret('grant'));
        $codes->method('expiresAt')->willReturn($expires);
        $codes->method('save')->willReturnArgument(0);
        $codes->method('get')->willReturn(new AuthorizationCode(new Secret('grant'), $expires, $this->client, $this->user));
        $codes->expects(self::once())->method('revoke')->with('grant')->willReturn(true);
        $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, false);
        $dpop = new Udibo\OAuth2\Resource\DpopVerifier($this->clock, new Udibo\OAuth2\Store\MemoryDpopReplayStore($this->clock));
        $server = $this->services(authorizationCode: $grant, dpop: $dpop);
        try {
            $server->generateAuthorizationCode($this->client, $this->user, challenge: self::challenge(), dpopJkt: str_repeat('A', 43));
            self::fail();
        } catch (OAuth2Error $error) {
            self::assertSame(ErrorCode::ServerError, $error->error);
        }
    }

    public function testCustomAuthorizationPage(): void
    {
        $codes = $this->tokens->authorizationCodes();
        $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true);
        $server = $this->services(authorizationCode: $grant);
        $challenge = Udibo\OAuth2\Pkce::challenge(new Secret(str_repeat('a', 43)));
        $record = $server->generateAuthorizationCode($this->client, $this->user, new Scope('offline_access'), challenge: $challenge, actor: new Udibo\OAuth2\ActorClaim('operator', 'app'));
        self::assertSame('S256', $record->challengeMethod);
        self::assertSame([], $record->scope?->tokens);
        self::assertSame($challenge, $codes->get($record->code->expose())->challenge);
        foreach ([
            [[], ErrorCode::InvalidRequest],
            [['challenge' => 'short'], ErrorCode::InvalidRequest],
            [['resource' => 'https://api.test'], ErrorCode::ServerError],
        ] as [$options, $error]) {
            try {
                $server->generateAuthorizationCode($this->client, $this->user, ...$options);
                self::fail();
            } catch (OAuth2Error $e) {
                self::assertSame($error, $e->error);
            }
        }
    }

    public function testCustomAuthorizationPageConfirmsRegistrationForNonceException(): void
    {
        $grant = new AuthorizationCodeGrant($this->tokens->authorizationCodes(), fn() => $this->user, static fn() => true, false);
        $keys = new SigningKeys([self::key()]);
        $server = $this->services(authorizationCode: $grant, keys: $keys);
        $public = new ClientRegistration('spa', [GrantType::AuthorizationCode]);
        $this->clients->add($public);
        $scope = new Scope('openid');
        foreach ([$public, new ClientRegistration('unknown', [GrantType::AuthorizationCode])] as $client) {
            try {
                $server->generateAuthorizationCode($client, $this->user, $scope, nonce: 'nonce-1');
                self::fail();
            } catch (OAuth2Error $error) {
                self::assertSame(ErrorCode::InvalidRequest, $error->error);
            }
        }
        $record = $server->generateAuthorizationCode($this->client, $this->user, $scope, nonce: 'nonce-1');
        self::assertSame('nonce-1', $record->nonce);

        $clients = $this->createMock(Udibo\OAuth2\Store\ClientServiceInterface::class);
        $clients->method('get')->willThrowException(new RuntimeException());
        $clients->expects(self::never())->method('getAuthenticated');
        $server = new ServerServices(self::ISSUER, $clients, $this->tokens, $this->clock, authorizationCode: $grant, keys: $keys);
        try {
            $server->generateAuthorizationCode($this->client, $this->user, $scope, nonce: 'nonce-1');
            self::fail();
        } catch (OAuth2Error $error) {
            self::assertSame(ErrorCode::ServerError, $error->error);
        }
    }

    public function testResourcePolicyAdapter(): void
    {
        $target = 'https://api.test';
        $policy = $this->createMock(Udibo\OAuth2\Server\ResourcePolicyInterface::class);
        $policy->expects(self::exactly(2))->method('acceptedResource')->willReturnCallback(function ($client, $user, $resource, $scope, $grant) use ($target) {
            self::assertSame($this->client, $client);
            self::assertSame(GrantType::ClientCredentials, $grant);
            return $resource === $target;
        });
        $server = $this->services(clientCredentials: true, resources: [$target], resourcePolicy: $policy);
        $params = ['grant_type' => 'client_credentials'];
        self::assertSame('invalid_target', $this->post($server, $params + ['resource' => 'https://other.test'])[1]->error);
        self::assertSame('invalid_target', $this->post($server, $params)[1]->error);
        self::assertSame(200, $this->post($server, $params + ['resource' => $target])[0]);
    }

    public function testResourceBindingAdapter(): void
    {
        $target = 'https://api.test';
        $codes = $this->createStub(AuthorizationCodeServiceInterface::class);
        $record = new AuthorizationCode(new Secret('presented'), $this->clock->now()->modify('+1 minute'), $this->client, $this->user, challenge: self::challenge(), challengeMethod: 'S256', resource: $target);
        $codes->method('get')->willReturn($record);
        foreach (['returned','stored','missing'] as $fault) {
            $store = $this->createMock(AuthorizationCodeTokenStoreInterface::class);
            $wrong = new Token(new Secret('stored-access'), $this->client, $this->user);
            $store->method('exchangeCode')->willReturnCallback(static fn($value, $code, $issued) => new Exchanged($fault === 'returned' ? $wrong : $issued));
            $store->method('getToken')->willReturn($fault === 'stored' ? $wrong : null);
            $store->expects(self::once())->method('revoke')->willReturn(true);
            $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, false);
            $server = $this->services(authorizationCode: $grant, tokens: $store, resources: [$target]);
            [$status, $body] = $this->post($server, ['grant_type' => 'authorization_code','code' => 'presented','code_verifier' => self::VERIFIER]);
            self::assertSame($fault === 'missing' ? 400 : 500, $status);
            self::assertObjectNotHasProperty('access_token', $body);
        }
    }

    public function testCodeReuseObserver(): void
    {
        $events = [];
        $observer = static function ($event) use (&$events) {
            $events[] = $event;
            throw new RuntimeException('observer failed');
        };
        $store = $this->createMock(AuthorizationCodeTokenStoreInterface::class);
        $store->expects(self::exactly(2))->method('revokeCode')->willReturn(false, true);
        $codes = $this->createStub(AuthorizationCodeServiceInterface::class);
        $codes->method('get')->willReturn(null);
        $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, onCodeReuse: $observer);
        $services = $this->services(tokens: $store, authorizationCode: $grant);
        foreach (['missing','replayed'] as $raw) {
            [$status,$body] = $this->post($services, ['grant_type' => 'authorization_code','code' => $raw]);
            self::assertSame(400, $status);
            self::assertSame('invalid_grant', $body->error);
        }
        self::assertCount(1, $events);
        self::assertSame(hash('sha256', 'replayed'), $events[0]->codeHash);
        self::assertSame($this->client, $events[0]->client);
        self::assertStringNotContainsString('replayed', print_r($events, true));
    }

    public function testSigningConfiguration(): void
    {
        $keys = new SigningKeys([self::key()]);
        self::assertCount(1, (new SigningKeys([self::key()], $keys->publicKeys()))->publicKeys());
        $sizes = ClientTokenSizes::check($this->client, $keys, self::ISSUER, $this->clock, scope: '0');
        self::assertSame('ES256', $sizes->idToken->alg->value);
        self::assertGreaterThan(0, $sizes->accessToken->bytes);
        $opaque = new ClientRegistration('opaque', accessTokenFormat: Udibo\OAuth2\AccessTokenFormat::Opaque);
        self::assertNull(ClientTokenSizes::check($opaque, $keys, self::ISSUER, idToken: false)->accessToken);
        $this->expectException(LengthException::class);
        ClientTokenSizes::check($this->client, $keys, self::ISSUER, $this->clock, scope: '0', maxAccessTokenBytes: $sizes->accessToken->bytes - 1);
    }

    public function testRefreshNarrowingPreservesGrant(): void
    {
        $services = $this->services(refreshToken: new RefreshTokenGrant());
        $token = new Token(new Secret('initial'), $this->client, $this->user, scope: new Scope('read write'));
        $this->tokens->saveRefreshToken(new RefreshToken($token, new Secret('renew'), familyId: 'family', familyCreatedAt: $this->clock->now()));
        [$status,$narrow] = $this->post($services, ['grant_type' => 'refresh_token','refresh_token' => 'renew','scope' => 'read']);
        self::assertSame(200, $status);
        self::assertSame('read', $narrow->scope);
        $stored = $this->tokens->getRefreshToken($narrow->refresh_token);
        self::assertSame('read write', (string) $stored?->refreshScope);
        self::assertSame('read', (string) $stored?->token->scope);
        self::assertSame('read write', $this->post($services, ['token' => $narrow->refresh_token], '/introspect')[1]->scope);
        self::assertSame('read', $this->post($services, ['token' => $narrow->access_token], '/introspect')[1]->scope);
        [$status,$full] = $this->post($services, ['grant_type' => 'refresh_token','refresh_token' => $narrow->refresh_token]);
        self::assertSame(200, $status);
        self::assertSame('read write', $full->scope);
        [, $error] = $this->post($services, ['grant_type' => 'refresh_token','refresh_token' => $full->refresh_token,'scope' => 'admin']);
        self::assertSame('invalid_scope', $error->error);
    }

    public function testRejectsWiderGrantReturnedByRotation(): void
    {
        $store = $this->createMock(Udibo\OAuth2\Store\RefreshTokenStoreInterface::class);
        $token = new Token(new Secret('initial'), $this->client, $this->user, scope: new Scope('read write'));
        $prior = new RefreshToken($token, new Secret('renew'), familyId: 'family', familyCreatedAt: $this->clock->now());
        $store->method('getRefreshToken')->willReturn($prior);
        $store->expects(self::once())->method('rotate')->willReturnCallback(static fn(RefreshToken $current, RefreshToken $next)
            => new RefreshToken($next->token, $next->refreshToken, familyId: $current->familyId, refreshScope: new Scope('admin')));
        $store->expects(self::once())->method('revokeFamily')->with('family')->willReturn(true);
        $services = $this->services(tokens: $store, refreshToken: new RefreshTokenGrant());
        [$status,$error] = $this->post($services, ['grant_type' => 'refresh_token','refresh_token' => 'renew','scope' => 'read']);
        self::assertSame(500, $status);
        self::assertSame('server_error', $error->error);
        self::assertFalse(isset($error->access_token));
    }

    public function testRefreshBudgetLogger(): void
    {
        $logger = $this->createMock(Psr\Log\LoggerInterface::class);
        $logger->expects(self::once())->method('warning')->willThrowException(new RuntimeException('unavailable'));
        $services = $this->services(refreshToken: new RefreshTokenGrant(), keys: new SigningKeys([self::key()]), maxIdTokenBytes: 1);
        $token = new Token(new Secret('initial'), $this->client, $this->user, scope: new Scope('openid'));
        $this->tokens->saveRefreshToken(new RefreshToken($token, new Secret('renew'), familyId: 'family', familyCreatedAt: $this->clock->now()));
        [$status,$answer] = $this->post($services, ['grant_type' => 'refresh_token', 'refresh_token' => 'renew'], logger: $logger);
        self::assertSame(200, $status);
        self::assertObjectNotHasProperty('id_token', $answer);
        self::assertObjectHasProperty('refresh_token', $answer);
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

    public static function signedSubjects(): iterable
    {
        $rows = json_decode(file_get_contents(__DIR__ . '/../../conformance/vectors/subject-expiry.json'), flags: JSON_THROW_ON_ERROR);
        foreach ($rows->cases as $index => $row) {
            yield "subject-expiry/cases/$index" => [$row];
        }
    }

    #[DataProvider('signedSubjects')]
    public function testSignedSubjectExpiry(stdClass $row): void
    {
        if ($row->blank ?? false) {
            self::assertFalse($row->accepted);
            $this->expectException(InvalidArgumentException::class);
        }
        $grant = new TokenExchangeGrant(allowMissingSubjectExpiryForIssuer: $row->allow ?? null);
        $this->clock->set(new DateTimeImmutable('@1000'));
        $keys = new SigningKeys([self::key()]);
        foreach ([true,false] as $stored) {
            $services = $this->services(keys: $keys, tokenExchange: $grant);
            $claims = (object) (['jti' => (string) (int) $stored] + (array) $row->claims);
            $value = $keys->sign($claims, 'at+jwt');
            $this->tokens->save(new Token($value, $this->client, $this->user, $this->clock->now()->modify('+20 seconds'), new Scope('read'), claims: $stored ? (object) ['may_act' => (object) ['client_id' => 'app']] : null));
            [$status,$body] = $this->post($services, [
                'grant_type' => GrantType::TokenExchange->value,
                'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
                'subject_token' => $value->expose(),
            ]);
            self::assertSame($row->accepted ? 200 : 400, $status, $row->name);
            if (!$row->accepted) {
                self::assertSame('invalid_request', $body->error, $row->name);
            }
        }
    }

    public function testBlankSubjectIssuerIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new TokenExchangeGrant(allowMissingSubjectExpiryForIssuer: '');
    }

    public function testSignedAndStoredActorRestrictionsBothApply(): void
    {
        $keys = new SigningKeys([self::key()]);
        $services = $this->services(keys: $keys, tokenExchange: new TokenExchangeGrant());
        foreach (['signature','signed','stored'] as $blocked) {
            $claims = (object) ['exp' => 4102444800,'may_act' => (object) ['client_id' => $blocked === 'signed' ? 'other' : 'app']];
            $value = $blocked === 'signature' ? new Secret('invalid.signed.token') : $keys->sign($claims, 'at+jwt');
            $stored = (object) ['may_act' => (object) ['client_id' => $blocked === 'stored' ? 'other' : 'app']];
            $this->tokens->save(new Token($value, $this->client, $this->user, claims: $stored));
            [$status,$body] = $this->post($services, [
                'grant_type' => GrantType::TokenExchange->value,
                'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
                'subject_token' => $value->expose(),
            ]);
            self::assertSame([400,'invalid_request'], [$status,$body->error], $blocked);
        }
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
        self::assertSame([['app',ErrorCode::InvalidRequest],['app',ErrorCode::InvalidRequest],[null,null]], $audit);
        $deny = $this->services(tokenExchange: new TokenExchangeGrant(mayAct: static fn() => false));
        [$status,$body] = $this->post($deny, $fields);
        self::assertSame([400,'invalid_request'], [$status,$body->error]);
    }

    public function testReplayDuringActorReadbackIsAnInvalidGrant(): void
    {
        $codes = $this->tokens->authorizationCodes();
        $codes->save(new AuthorizationCode(new Secret('code'), $this->clock->now()->modify('+1 minute'), $this->client, $this->user, challenge: self::challenge(), challengeMethod: 'S256', actor: new Udibo\OAuth2\ActorClaim('support', 'console')));
        $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, false);
        $fields = ['grant_type' => 'authorization_code','code' => 'code','code_verifier' => self::VERIFIER];
        $issued = $replay = null;
        $store = $this->createMock(AuthorizationCodeTokenStoreInterface::class);
        $store->method('getToken')->willReturnCallback($this->tokens->getToken(...));
        $store->method('exchangeCode')->willReturnCallback(function ($code, $record, $token) use ($grant, $fields, &$issued, &$replay) {
            $issued = $token->accessToken->expose();
            $outcome = $this->tokens->exchangeCode($code, $record, $token);
            $replay = $this->post($this->services(authorizationCode: $grant), $fields);
            return $outcome;
        });
        $logger = $this->createMock(Psr\Log\LoggerInterface::class);
        $logger->expects(self::once())->method('warning');
        [$status,$body] = $this->post($this->services(tokens: $store, authorizationCode: $grant), $fields, logger: $logger);
        self::assertSame([400,'invalid_grant'], [$status,$body->error]);
        self::assertSame([400,'invalid_grant'], [$replay[0],$replay[1]->error]);
        self::assertNull($this->tokens->getToken($issued));
    }

    #[DataProvider('storedBindings')]
    public function testDpopBindingIsReadBackFromStorage(string $grant, string $access, string $refresh, int $status, ?string $code, bool $revokes = true): void
    {
        $proof = new Udibo\OAuth2\Client\DpopProof(Udibo\OAuth2\Client\DpopProof::generateKey());
        $dpop = new Udibo\OAuth2\Resource\DpopVerifier($this->clock, new Udibo\OAuth2\Store\MemoryDpopReplayStore($this->clock));
        $url = self::ISSUER . '/token';
        $jkt = $dpop->verify($proof->sign('POST', $url, $this->clock), 'POST', $url);
        $bound = new Token(new Secret('parent-access'), $this->client, $this->user, confirmation: new Udibo\OAuth2\TokenConfirmation($jkt));
        $this->tokens->saveRefreshToken(new RefreshToken($bound, new Secret('parent'), familyId: 'family', familyCreatedAt: $this->clock->now()));
        $codes = $this->tokens->authorizationCodes();
        $codes->save(new AuthorizationCode(new Secret('code'), $this->clock->now()->modify('+1 minute'), $this->client, $this->user, challenge: self::challenge(), challengeMethod: 'S256'));
        $fault = fn(string $how, ?Token $token): ?Token => $how === 'gone' || $token === null ? null : ($how === 'kept' ? $token
            : new Token($token->accessToken, $token->client, $token->user, $token->accessTokenExpiresAt, $token->scope, confirmation: $how === 'rekeyed' ? new Udibo\OAuth2\TokenConfirmation(str_repeat('A', 43)) : null));
        $issued = null;
        if ($grant === 'authorization_code') {
            $store = $this->createMock(AuthorizationCodeTokenStoreInterface::class);
            $store->method('exchangeCode')->willReturnCallback($this->tokens->exchangeCode(...));
        } else {
            $store = $this->createMock(Udibo\OAuth2\Store\RefreshTokenStoreInterface::class);
            $store->method('rotate')->willReturnCallback($this->tokens->rotate(...));
        }
        $store->method('save')->willReturnCallback($this->tokens->save(...));
        $store->method('revoke')->willReturnCallback(fn(...$args) => $revokes ? $this->tokens->revoke(...$args) : throw new RuntimeException());
        $store->method('getToken')->willReturnCallback(function ($value) use ($fault, $access, &$issued) {
            $issued = $value;
            return $fault($access, $this->tokens->getToken($value));
        });
        $store->method('getRefreshToken')->willReturnCallback(function ($value) use ($fault, $refresh) {
            $found = $this->tokens->getRefreshToken($value);
            $token = $value === 'parent' ? $found?->token : $fault($refresh, $found?->token);
            return $token === null ? null : new RefreshToken($token, $found->refreshToken, $found->refreshTokenExpiresAt, $found->familyId, $found->familyCreatedAt);
        });
        $grants = $grant === 'authorization_code' ? ['authorizationCode' => new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, false)] : ['refreshToken' => new RefreshTokenGrant()];
        $services = $this->services(...$grants, tokens: $store, clientCredentials: true, dpop: $dpop);
        $server = new AuthorizationServer($services, $this->http, $this->http);
        $response = $server->handle(new ServerRequest('POST', $url, ['Content-Type' => 'application/x-www-form-urlencoded','DPoP' => $proof->sign('POST', $url, $this->clock)->expose()], http_build_query(['grant_type' => $grant,'refresh_token' => 'parent','code' => 'code','code_verifier' => self::VERIFIER,'client_id' => 'app','client_secret' => 'test-only'])));
        $body = json_decode((string) $response->getBody());
        self::assertSame([$status,$code], [$response->getStatusCode(),$body->error ?? null]);
        self::assertSame($code !== null, !isset($body->access_token));
        self::assertNotNull($issued);
        self::assertSame($code !== null && $revokes, $this->tokens->getToken($issued) === null);
    }

    public static function storedBindings(): iterable
    {
        yield 'kept' => ['refresh_token','kept','kept',200,null];
        yield 'access unbound' => ['refresh_token','unbound','kept',500,'server_error'];
        yield 'access rekeyed' => ['refresh_token','rekeyed','kept',500,'server_error'];
        yield 'refresh rekeyed' => ['refresh_token','kept','rekeyed',500,'server_error'];
        yield 'gone and revocation fails' => ['refresh_token','gone','gone',400,'invalid_grant',false];
        yield 'code kept' => ['authorization_code','kept','kept',200,null];
        yield 'code gone' => ['authorization_code','gone','gone',400,'invalid_grant'];
        yield 'refresh unbound' => ['refresh_token','kept','unbound',500,'server_error'];
        yield 'pair gone' => ['refresh_token','gone','gone',400,'invalid_grant'];
        yield 'gone and unbound' => ['refresh_token','gone','unbound',500,'server_error'];
        yield 'machine unbound' => ['client_credentials','unbound','kept',500,'server_error'];
        yield 'machine gone' => ['client_credentials','gone','kept',500,'server_error'];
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
        $response = $server->handle(new ServerRequest('GET', self::ISSUER . '/authorize?prompt=login&max_age=0&client_id=app&response_type=code&state=0&code_challenge=' . self::challenge()));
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
        $codes->method('get')->willReturnCallback(fn($raw) => new AuthorizationCode(new Secret($raw), $this->clock->now()->modify('+1 minute'), $this->client, $this->user, new Scope('openid'), challenge: self::challenge(), challengeMethod: 'S256'));
        $keys = new SigningKeys([self::key()]);
        $grant = new AuthorizationCodeGrant($codes, fn() => $this->user, static fn() => true, false);
        $services = $this->services(tokens: $store, authorizationCode: $grant, keys: $keys, claims: static fn() => (object) ['profile' => str_repeat('a', 4000)]);
        self::assertSame(500, $this->post($services, ['grant_type' => 'authorization_code','code' => 'issued','code_verifier' => self::VERIFIER])[0]);
        $jwt = new JwtTokenGenerator(self::ISSUER, str_repeat('a', 8000), $keys, $this->clock);
        $services = $this->services(tokens: $store, authorizationCode: $grant, generator: $jwt);
        self::assertSame(500, $this->post($services, ['grant_type' => 'authorization_code','code' => 'issued','code_verifier' => self::VERIFIER])[0]);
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
    public function testMetadataMatrix(): void
    {
        $spec = Yaml::parseFile('../spec/metadata.yaml');
        $conditions = array_column($spec['conditions'], 'name');
        $flags = array_values(array_diff($conditions, ['challenge_methods']));
        $paths = array_column(Yaml::parseFile('../spec/endpoints.yaml')['endpoints'], 'path', 'metadata_field');
        $keys = new SigningKeys([self::key()]);
        $grant = new AuthorizationCodeGrant($this->tokens->authorizationCodes(), fn() => $this->user, static fn() => true);
        $devices = $this->tokens->devices();
        $dpop = new Udibo\OAuth2\Resource\DpopVerifier($this->clock, new Udibo\OAuth2\Store\MemoryDpopReplayStore($this->clock));
        $users = new MemoryUserService();
        foreach (range(0, (1 << count($flags)) - 1) as $mask) {
            $enabled = [];
            foreach ($flags as $bit => $name) {
                $enabled[$name] = ($mask & (1 << $bit)) !== 0;
            }
            $code = $enabled['authorization_code_grant'];
            $enabled['challenge_methods'] = $code;
            $signed = $enabled['signing_keys'];
            $services = $this->services(
                authorizationCode: $code ? $grant : null,
                devices: $enabled['device_authorization'] ? $devices : null,
                claimsSupported: $enabled['claims_supported'] ? ['sub','name'] : null,
                acrValuesSupported: $enabled['acr_values'] ? ['urn:test:high'] : [],
                dpop: $enabled['dpop'] ? $dpop : null,
                keys: $signed ? $keys : null,
                scopes: $enabled['scopes_supported'] ? new Scope('openid profile') : null,
                endSession: $enabled['end_session'] ? static fn() => null : null,
                refreshToken: new RefreshTokenGrant(),
                clientCredentials: true,
                legacyPassword: $users,
                tokenExchange: new TokenExchangeGrant(),
            );
            $expected = [];
            foreach ($spec['fields'] as $field) {
                if (array_diff($field['when'], array_keys(array_filter($enabled))) !== []) {
                    continue;
                }
                $key = $field['name'];
                $expected[$key] = $field['value'] ?? match ($key) {
                    'issuer' => self::ISSUER,
                    'grant_types_supported' => array_values(array_intersect($spec['grant_type_order'], array_map(static fn($g) => $g->value, array_filter(GrantType::cases(), static fn($g) => match ($g) {
                        GrantType::AuthorizationCode => $code,
                        GrantType::DeviceCode => $enabled['device_authorization'],
                        default => true,
                    })))),
                    'response_types_supported' => $code ? ['code'] : [],
                    'code_challenge_methods_supported' => ['S256'],
                    'prompt_values_supported' => ['none','login','consent'],
                    'scopes_supported' => ['openid','profile'],
                    'claims_supported' => ['sub','name'],
                    'id_token_signing_alg_values_supported' => ['ES256'],
                    'acr_values_supported' => ['urn:test:high'],
                    default => self::ISSUER . $paths[$key],
                };
            }
            ksort($expected);
            $server = new AuthorizationServer($services, $this->http, $this->http);
            foreach ([Endpoint::Metadata,Endpoint::OidcMetadata] as $endpoint) {
                $reply = $server->handle(new ServerRequest('GET', $services->endpoints[$endpoint->value]));
                if (!$signed && $endpoint === Endpoint::OidcMetadata) {
                    self::assertSame(404, $reply->getStatusCode());
                    continue;
                }
                $actual = (array) json_decode((string) $reply->getBody(), flags: JSON_THROW_ON_ERROR);
                ksort($actual);
                self::assertSame($expected, $actual, "metadata combination $mask");
            }
        }
    }

    public function testSignInReceivesParsedRequest(): void
    {
        $seen = $consent = null;
        $grant = new AuthorizationCodeGrant($this->tokens->authorizationCodes(), function ($request) use (&$seen) {
            $seen = $request->getAttribute(Udibo\OAuth2\Server\AuthenticationRequest::class);
            return $this->user;
        }, static function ($request) use (&$consent) {
            $consent = $request->getAttribute(Udibo\OAuth2\Server\AuthenticationRequest::class);
            return true;
        }, false, fn() => new AuthenticationContext($this->clock->now()), static fn() => new Udibo\OAuth2\ActorClaim('support', 'console'));
        $services = $this->services(authorizationCode: $grant, promptValuesSupported: ['select_account','select_account']);
        $server = new AuthorizationServer($services, $this->http, $this->http);
        $request = new ServerRequest('GET', self::ISSUER . '/authorize?client_id=app&response_type=code&state=s&prompt=select_account&max_age=5&acr_values=high++0+high&code_challenge=' . self::challenge());
        self::assertSame(302, $server->handle($request)->getStatusCode());
        self::assertSame(['select_account'], $seen->prompt);
        self::assertSame(['high','0'], $seen->acrValues);
        self::assertNull($seen->actor);
        self::assertSame('support', $consent->actor->sub);
        self::assertSame($this->client, $seen->client);
        self::assertSame('https://app.example/return', $seen->redirectUri);
        self::assertSame(5, $seen->maxAge);
        self::assertNull($request->getAttribute(Udibo\OAuth2\Server\AuthenticationRequest::class));
        $this->expectException(InvalidArgumentException::class);
        $this->services(promptValuesSupported: ['bad name']);
    }
}
