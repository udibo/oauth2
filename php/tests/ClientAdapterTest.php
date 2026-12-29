<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Request,Response};
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\{OAuth2Error,Secret};
use Udibo\OAuth2\Client\{ClientHttp,DirectClient,DpopProof,IdTokenVerifier,RefreshedRequestException,TokenBundle};
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/Support.php';

final class ClientAdapterTest extends TestCase
{
    use Refusals;
    private ManualClock $clock;
    private Psr17Factory $factory;
    private ClientInterface $transport;
    private ClientHttp $http;
    private const array FIXED = ['authorization' => 'https://as.test/authorize','token' => 'https://as.test/token','jwks' => 'https://as.test/keys'];

    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@1000'));
        $this->factory = new Psr17Factory();
        $this->transport = $this->createStub(ClientInterface::class);
        $this->http = new ClientHttp($this->transport, $this->factory, $this->factory);
    }

    private function client(?array $fixed = self::FIXED, ?DpopProof $proof = null, string $redirect = 'https://rp.test/login', ?Secret $secret = null): DirectClient
    {
        return new DirectClient($this->http, $this->clock, new MemoryAuthRequestStorage($this->clock), 'https://as.test', 'rp', $redirect, $secret, endpoints: $fixed, dpop: $proof);
    }

    private function refused(Closure $fn): void
    {
        self::assertNotSame('', $this->refusal($fn, InvalidArgumentException::class, RuntimeException::class, LogicException::class)->getMessage());
    }

    public function testRemovedMemoArgumentCannotBeSilentlyIgnored(): void
    {
        $constructor = new ReflectionClass(DirectClient::class);
        $this->expectException(ArgumentCountError::class);
        $this->expectExceptionMessage('jwksCache');
        $constructor->newInstanceArgs([$this->http, $this->clock, null, 'https://as.test', 'rp', null, null, null, null, null, null, new Random\Engine\Secure(), null, null, null, ['RS256'], null]);
    }

    public function testExchangeWithBrowserScopedStore(): void
    {
        $this->transport->method('sendRequest')->willReturn(new Response(200, ['Content-Type' => 'application/json'], '{"access_token":"fixture","token_type":"Bearer","refresh_token":"next"}'));
        $storage = new MemoryAuthRequestStorage($this->clock);
        $browser = new DirectClient($this->http, $this->clock, $storage, 'https://as.test', 'rp', 'https://rp.test/login', endpoints: self::FIXED);
        $state = $browser->login(returnTo: '/orders')->state;
        $this->clock->advance(600);
        $client = $this->client();
        $query = 'iss=https%3A%2F%2Fas.test&state=' . $state->expose() . '&code=fixture';
        $client->verifyAuthorizationResponseIssuer($query);
        $result = $client->exchangeAuthorizationCode('https://rp.test/login?' . $query, authRequestStorage: $storage);
        self::assertSame('/orders', $result->returnTo);
        self::assertStringContainsString('refresh_token', $result->raw->expose());
        self::assertTrue($result->tokens->refreshToken?->matches('next'));
        self::assertNull($storage->get($state->expose()));
        foreach ([$query . '&iss=other','iss='] as $invalid) {
            try {
                $client->verifyAuthorizationResponseIssuer($invalid);
                self::fail('Expected issuer refusal');
            } catch (OAuth2Error $e) {
                self::assertSame('invalid_request', $e->error->value);
            }
        }
    }

    public function testDirectGrantAndUserInfoTransport(): void
    {
        $key = SigningKey::generate();
        $jwt = $key->sign((object) ['iss' => 'https://as.test','aud' => 'rp','sub' => 'alice','iat' => 1000,'exp' => 1200]);
        $calls = [];
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) use ($jwt, $key, &$calls) {
            $calls[] = $request;
            $body = match ($request->getUri()->getPath()) {
                '/token' => ['access_token' => 'credential','token_type' => 'Bearer','id_token' => $jwt->expose()],
                '/keys' => ['keys' => [$key->publicJwk()]],
                '/me' => ['sub' => 'alice','name' => 'Alice'],
            };
            return new Response(200, [], json_encode($body));
        });
        $client = $this->client(self::FIXED + ['userinfo' => 'https://as.test/me'], secret: new Secret('confidential'));
        self::assertFalse($client->usesDpop());
        $this->refused(fn() => $client->discover());
        $bundle = $client->getClientCredentialsToken(new Udibo\OAuth2\Scope('0'));
        self::assertStringContainsString('grant_type=client_credentials', (string) $calls[0]->getBody());
        self::assertStringContainsString('scope=0', (string) $calls[0]->getBody());
        self::assertSame('alice', $client->verifyIdToken($jwt)->sub);
        foreach ([
            [['iss' => 'https://other.example'],'configured issuer'],
            [['iat' => 1300],'clocks'],
            [['nbf' => 1300],'clocks'],
        ] as [$change, $hint]) {
            $invalid = $key->sign((object) ($change + ['iss' => 'https://as.test','aud' => 'rp','sub' => 'alice','iat' => 1000,'exp' => 1800]));
            try {
                $client->verifyIdToken($invalid);
                self::fail('Invalid ID token accepted');
            } catch (OAuth2Error $error) {
                self::assertSame('server_error', $error->error->value);
                self::assertStringContainsString($hint, $error->getMessage());
                self::assertStringNotContainsString('other.example', $error->getMessage());
            }
        }
        self::assertSame('Alice', $client->getUserInfo($bundle)->name);
        self::assertSame('Bearer credential', end($calls)->getHeaderLine('Authorization'));
        $result = $client->exchangeRefreshToken(new Secret('refresh'), $jwt);
        self::assertNull($result->tokens->refreshToken);
        self::assertSame('alice', $result->tokens->subject);
        $this->refused(fn() => $client->getUserInfo(new TokenBundle(new Secret('a'), 'Bearer', subject: 'bob')));
        $this->refused(fn() => $client->getUserInfo(new TokenBundle(new Secret('a'), 'Bearer', idToken: $jwt, subject: 'bob')));
        $this->refused(fn() => $this->client()->getClientCredentialsToken());
        $this->refused(fn() => $client->exchangeRefreshToken(new Secret('')));
        $this->refused(fn() => $client->exchangeRefreshToken(new Secret('refresh'), new Secret('bad')));
        $other = $key->sign((object) ['iss' => 'https://other.test','sub' => 'alice']);
        $this->refused(fn() => $client->exchangeRefreshToken(new Secret('refresh'), $other));
    }

    public function testDiscoverySnapshotsAndUserInfoBound(): void
    {
        $this->transport->method('sendRequest')->willReturnCallback(static fn($request) => new Response(200, [], $request->getUri()->getPath() === '/me'
            ? json_encode(['sub' => 'a','name' => str_repeat('x', 65536)])
            : '{"issuer":"https://as.test","userinfo_endpoint":"https://as.test/me"}'));
        $client = $this->client(null);
        $doc = $client->discover();
        $doc->userinfo_endpoint = 'https://unused.test/me';
        self::assertSame('https://as.test/me', $client->discover()->userinfo_endpoint);
        $this->refused(fn() => $client->getUserInfo(new TokenBundle(new Secret('token'), 'Bearer')));
        try {
            $client->verifyIdToken(new Secret('invalid'));
            self::fail('Expected an upstream token refusal');
        } catch (OAuth2Error $error) {
            self::assertTrue($error->upstream);
            self::assertSame('server_error', $error->error->value);
            self::assertNotNull($error->getPrevious());
        }
    }

    public function testIntrospectionTransport(): void
    {
        $client = $this->client(self::FIXED + ['introspection' => 'https://as.test/check'], secret: new Secret('client-fixture'));
        $token = new Secret('token-fixture');
        $this->refused(fn() => $this->client()->introspect($token));
        $this->refused(fn() => $client->introspect(new Secret('')));
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) {
            self::assertSame('https://as.test/check', (string) $request->getUri());
            self::assertStringStartsWith('Basic ', $request->getHeaderLine('Authorization'));
            $valid = (string) $request->getBody() === 'token=token-fixture&token_type_hint=refresh_token';
            return new Response(200, [], $valid ? '{"active":true,"claims":{"0":"zero"}}' : '{"active":"yes"}');
        });
        $result = $client->introspect($token, Udibo\OAuth2\TokenTypeHint::RefreshToken);
        self::assertTrue($result->active);
        self::assertInstanceOf(stdClass::class, $result->claims);
        try {
            $client->introspect($token);
            self::fail();
        } catch (OAuth2Error $error) {
            self::assertTrue($error->upstream);
        }
    }

    public function testIntrospectionTransportErrors(): void
    {
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) {
            return match ((string) $request->getBody()) {
                'token=down' => throw new RuntimeException('transport failure'),
                'token=json' => new Response(200, [], '{'),
                'token=oauth' => new Response(401, [], '{"error":"invalid_client"}'),
            };
        });
        $client = $this->client(self::FIXED + ['introspection' => 'https://as.test/check'], secret: new Secret('client-fixture'));
        foreach (['down' => 'temporarily_unavailable', 'json' => 'server_error', 'oauth' => 'invalid_client'] as $input => $code) {
            try {
                $client->introspect(new Secret($input));
                self::fail();
            } catch (OAuth2Error $error) {
                self::assertTrue($error->upstream);
                self::assertSame($code, $error->error->value);
            }
        }
    }

    public function testConfigurationBoundaries(): void
    {
        $this->refused(fn() => new ClientHttp($this->transport, $this->factory, $this->factory, 0));
        $this->refused(fn() => new TokenBundle(new Secret(''), 'Bearer'));
        $this->refused(fn() => new DpopProof(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC,'curve_name' => 'secp384r1'])));
        $this->refused(fn() => $this->client([]));
        $this->refused(fn() => $this->client(self::FIXED + ['unsupported' => 'https://as.test/x']));
        $this->refused(fn() => $this->client(redirect: 'https://rp.test/c?state=x'));
        $this->refused(fn() => $this->client(redirect: ''));
        $this->refused(fn() => $this->client(secret: new Secret('')));
        $client = $this->client();
        foreach ([['0'],['a' => []],['a.b' => '1'],['NonCe' => '2']] as $extra) {
            $this->refused(fn() => $client->login(extra: $extra));
        }
        $this->refused(fn() => $client->callback('https://rp.test/login'));
        $this->refused(fn() => $client->callback('https://rp.test/login?state=s&state=t'));
        $this->refused(fn() => $client->callback('https://rp.test/other'));
        $this->refused(fn() => $client->pollDeviceToken(new Secret('')));
        $this->refused(fn() => $client->revoke(new Secret(''), Udibo\OAuth2\TokenTypeHint::AccessToken));
        foreach (['https://u@as.test/','https://as.test/#','http://as.test/'] as $url) {
            $this->refused(fn() => $this->http->request('GET', $url));
        }
        $http = new ClientHttp($this->transport, $this->factory, $this->factory, allowPrivateNetwork: false);
        $this->refused(fn() => $http->send(new Request('GET', 'https://as.test/')));
    }

    public function testPsrStreamingBoundaries(): void
    {
        $this->transport->method('sendRequest')->willReturn(new Response(200, [], "\xef\xbb\xbf{}"), new Response(200, [], str_repeat(' ', 262145)), new Response(200, [], '[]'), new Response(200, [], '{}'));
        $request = new Request('GET', 'https://as.test/');
        self::assertEquals(new stdClass(), $this->http->json($request));
        $this->refused(fn() => $this->http->json($request));
        $this->refused(fn() => $this->http->json($request));
        $ticks = [1,2,1000002];
        $http = new ClientHttp($this->transport, $this->factory, $this->factory, 1, true, static function () use (&$ticks) {
            return array_shift($ticks);
        });
        $this->expectExceptionMessage('deadline exceeded');
        $http->json($request);
    }

    public function testPsrTransportFailureAfterRotation(): void
    {
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) {
            if ($request->getMethod() === 'POST') {
                return new Response(200, [], '{"access_token":"b","token_type":"Bearer","refresh_token":"new"}');
            }
            throw new class ('transport details') extends RuntimeException implements Psr\Http\Client\ClientExceptionInterface {};
        });
        $tokens = new TokenBundle(new Secret('a'), 'Bearer', $this->clock->now(), refreshToken: new Secret('old'));
        try {
            $this->client()->request(new Request('GET', 'https://rp.test/resource'), $tokens);
            self::fail('Expected failure after rotation');
        } catch (RefreshedRequestException $error) {
            self::assertSame('new', $error->tokens->refreshToken->expose());
            self::assertNull($error->getPrevious());
        }
    }

    public function testPsrProofRetriesRewindStream(): void
    {
        $proof = new DpopProof(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC,'curve_name' => 'prime256v1']));
        for ($i = 0;$i < 101;++$i) {
            $proof->remember("https://h$i.test", 'nonce');
        }
        $bodies = [];
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) use (&$bodies) {
            $bodies[] = $request->getBody()->getContents();
            return new Response(401, ['DPoP-Nonce' => 'second','WWW-Authenticate' => 'DPoP error="use_dpop_nonce"']);
        });
        $client = $this->client(proof: $proof);
        $request = new Request('POST', 'https://rp.test/item', [], 'payload');
        $this->refused(fn() => $client->request($request, new TokenBundle(new Secret('a'), 'Bearer')));
        $client->request($request, new TokenBundle(new Secret('a'), 'DPoP'));
        self::assertSame(['payload','payload'], $bodies);
    }

    public function testPsrClockControlsDeviceWait(): void
    {
        $this->transport->method('sendRequest')->willReturn(new Response(400, [], '{"error":"authorization_pending"}'), new Response(400, [], '{"error":"slow_down"}'));
        $waits = [];
        try {
            $this->client()->pollDeviceToken(new Secret('code'), 1, new DateTimeImmutable('@1007'), function ($duration) use (&$waits) {
                $waits[] = $duration;
                $this->clock->advance($duration);
            });
            self::fail('Missing polling deadline');
        } catch (OAuth2Error) {
            self::assertSame([1,6], $waits);
        }
    }

    public function testPsrKeyCacheAndSkew(): void
    {
        $material = json_decode(file_get_contents('../conformance/vectors/jws.json'))->keys->{'es256-a'};
        $key = new SigningKey($material);
        unset($material->d);
        $cache = $this->createStub(CacheInterface::class);
        $saved = [];
        $cache->method('get')->willReturnCallback(static function ($name) use (&$saved) {
            return $saved[$name] ?? null;
        });
        $cache->method('set')->willReturnCallback(static function ($name, $value) use (&$saved) {
            $saved[$name] = $value;
            return true;
        });
        $this->transport->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], json_encode(['keys' => [(object) ['kid' => $material->kid],$material]])));
        $verify = new IdTokenVerifier($this->http, $this->clock, 'https://as.test', 'rp', $cache);
        $claims = (object) ['iss' => 'https://as.test','aud' => 'rp','sub' => 'subject','iat' => 800,'exp' => 881];
        $jwt = $key->sign($claims);
        $check = fn() => $verify->identity($jwt, self::FIXED['jwks'], null, ['ES256'])[0];
        self::assertSame('subject', $check());
        self::assertSame('subject', $check());
        $this->clock->advance(1);
        $this->refused($check);
    }
    public function testUnknownKeyIdsFetchTheIssuerKeySetAtMostOncePerInterval(): void
    {
        $material = json_decode(file_get_contents('../conformance/vectors/jws.json'))->keys->{'es256-a'};
        $key = new SigningKey($material);
        unset($material->d);
        $fetches = 0;
        $this->transport->method('sendRequest')->willReturnCallback(static function () use (&$fetches, $material) {
            ++$fetches;
            return new Response(200, [], json_encode(['keys' => [$material]]));
        });
        $verify = new IdTokenVerifier($this->http, $this->clock, 'https://as.test', 'rp');
        $claims = (object) ['iss' => 'https://as.test','aud' => 'rp','sub' => 'subject','iat' => 800,'exp' => 2000];
        $forged = explode('.', $key->sign($claims)->expose());
        $forged[0] = rtrim(strtr(base64_encode(json_encode(['alg' => 'ES256','kid' => 'unknown'])), '+/', '-_'), '=');
        $unknown = new Secret(implode('.', $forged));
        for ($i = 0; $i < 5; ++$i) {
            $this->refused(fn() => $verify->identity($unknown, self::FIXED['jwks'], null, ['ES256'])[0]);
        }
        self::assertSame(1, $fetches);
        self::assertSame('subject', $verify->identity($key->sign($claims), self::FIXED['jwks'], null, ['ES256'])[0]);
        self::assertSame(1, $fetches);
        $this->clock->advance(31);
        $this->refused(fn() => $verify->identity($unknown, self::FIXED['jwks'], null, ['ES256'])[0]);
        self::assertSame(2, $fetches);
    }
    public function testGeneratedKeyInPsrMetadata(): void
    {
        $key = SigningKey::generate();
        $metadata = (object) ['issuer' => 'https://as.test','authorization_endpoint' => self::FIXED['authorization'],'token_endpoint' => self::FIXED['token'],'id_token_signing_alg_values_supported' => [$key->algorithm]];
        $token = $key->sign((object) ['sub' => 'a','iss' => 'https://as.test','aud' => 'rp','exp' => 1234,'iat' => 1000]);
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) use ($metadata, $token) {
            $body = match ($request->getUri()->getPath()) {
                '/keys' => ['keys' => new stdClass()],
                '/token' => ['access_token' => 'token','token_type' => 'Bearer','id_token' => $token->expose()],
                default => $metadata,
            };
            return new Response(200, [], json_encode($body));
        });
        $verifier = new IdTokenVerifier($this->http, $this->clock, 'https://as.test', 'rp');
        $this->refused(fn() => $verifier->identity($token, self::FIXED['jwks'], null, ['ES256']));
        $this->refused(fn() => (new Udibo\OAuth2\Crypto\VerificationKey($key->publicJwk(), 'ES256'))->accessToken($token, $this->clock, 'issuer', 'audience', -1));
        $client = $this->client(null);
        $bundle = new TokenBundle(new Secret('token'), 'Bearer', refreshToken: new Secret('refresh'));
        $this->refused(fn() => $client->refresh($bundle, new Udibo\OAuth2\Scope('0')));
        try {
            $client->verifyLogoutToken($token);
            self::fail();
        } catch (OAuth2Error $error) {
            self::assertTrue($error->upstream);
        }
        $state = $client->login()->state->expose();
        $this->refused(fn() => $client->callback('https://rp.test/login?state=' . $state));
        $metadata->id_token_signing_alg_values_supported = ['ES256',null];
        $this->refused(fn() => $this->client(null)->login());
        $metadata->authorization_response_iss_parameter_supported = 'true';
        $this->refused(fn() => $this->client(null)->login());
    }
    public function testBackchannelVerificationThroughPsrAdapters(): void
    {
        $keys = json_decode(file_get_contents('../conformance/vectors/jws.json'))->keys;
        $key = new SigningKey($keys->{'es256-a'});
        $other = new SigningKey($keys->{'es256-b'});
        unset($keys->{'es256-a'}->d);
        $this->transport->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], json_encode(['keys' => [$keys->{'es256-a'}]])));
        $client = new DirectClient($this->http, $this->clock, new MemoryAuthRequestStorage($this->clock), 'https://as.test', 'bff', 'https://rp.test/login', endpoints: self::FIXED);
        $suite = Symfony\Component\Yaml\Yaml::parseFile('../conformance/bff-scenarios/backchannel.yaml', Symfony\Component\Yaml\Yaml::PARSE_OBJECT_FOR_MAP);
        $checked = 0;
        foreach ($suite->scenarios as $scenario) {
            $replay = new Udibo\OAuth2\Store\MemoryDpopReplayStore($this->clock);
            foreach ($scenario->steps as $step) {
                $signed = $step->form->logout_token->{'$signed'} ?? null;
                $status = $step->expect->status ?? null;
                if ($signed === null || !is_int($status) || $scenario->id === 'bff.backchannel.body-cap') {
                    continue;
                }
                ++$checked;
                $claims = $signed->claims;
                $claims->iss = 'https://as.test';
                $claims->iat = 1000;
                $claims->exp = 4600;
                $jwt = (isset($signed->key) ? $other : $key)->sign($claims, 'logout+jwt');
                try {
                    $subject = $client->verifyLogoutToken($jwt, $replay);
                    self::assertEquals($subject->sub, $client->verifyLogoutToken($jwt)->sub);
                    self::assertSame(200, $status, $scenario->id);
                    self::assertTrue($subject->matches($claims->sub ?? null, isset($claims->sid) ? new Secret($claims->sid) : null));
                    if ($subject->sid !== null) {
                        self::assertFalse($subject->matches($claims->sub ?? null, new Secret('different')));
                        self::assertStringNotContainsString($claims->sid, json_encode($subject));
                    }
                } catch (OAuth2Error $failure) {
                    self::assertTrue($failure->upstream);
                    self::assertSame(400, $status, $scenario->id);
                }
            }
        }
        self::assertGreaterThanOrEqual(12, $checked);
    }

    public function testMachineClientNeedsOnlyTokenEndpoint(): void
    {
        $this->transport->method('sendRequest')->willReturn(new Response(200, [], '{"access_token":"token","token_type":"Bearer"}'));
        $client = new DirectClient($this->http, $this->clock, null, 'https://as.test', 'machine', null, new Secret('fixture'), endpoints: ['token' => 'https://as.test/token']);
        self::assertTrue($client->getClientCredentialsToken()->accessToken->matches('token'));
        foreach ([fn() => $client->login(),fn() => $client->exchangeAuthorizationCode('https://rp.test/')] as $call) {
            try {
                $call();
                self::fail();
            } catch (LogicException $failure) {
                self::assertStringContainsString('Browser login', $failure->getMessage());
            }
        }
    }

    public function testSignedCallbackAgeAndAlgorithmConfiguration(): void
    {
        $issuer = 'https://as.test';
        $storage = new MemoryAuthRequestStorage($this->clock);
        $client = new DirectClient($this->http, $this->clock, $storage, $issuer, 'rp', 'https://rp.test/login', endpoints: self::FIXED);
        foreach ([[], ['none'], ['HS256'], [2 => 'ES256']] as $invalid) {
            $this->refused(fn() => new DirectClient($this->http, $this->clock, null, $issuer, 'rp', null, idTokenAlgorithms: $invalid));
        }
        $this->refused(fn() => $client->login(extra: ['max_age' => '-1']));
        $configured = fn(string $query) => new DirectClient($this->http, $this->clock, $storage, $issuer, 'rp', 'https://rp.test/login', endpoints: ['authorization' => 'https://as.test/auth?' . $query]);
        $this->refused(fn() => $configured('max_age=1&max_age=2')->login());
        foreach ([[[],60], [['max_age' => ''],null], [['max_age' => '0'],0]] as [$extra,$expected]) {
            $start = $configured('max_age=60')->login(extra: $extra);
            self::assertSame($expected, $storage->get($start->state->expose())->maxAge);
        }
        $key = SigningKey::generate();
        $claims = (object) ['iss' => $issuer,'aud' => 'rp','iat' => 980,'exp' => 1500,'sub' => 'user','auth_time' => 800];
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) use ($key, $claims) {
            $data = (string) $request->getUri() === self::FIXED['jwks'] ? ['keys' => [$key->publicJwk()]]
                : ['access_token' => 'access','token_type' => 'Bearer','id_token' => $key->sign($claims)->expose()];
            return new Response(200, [], json_encode($data));
        });
        foreach ([null,0,60] as $age) {
            $login = $client->login(extra: $age === null ? [] : ['max_age' => (string) $age]);
            $state = $login->state->expose();
            self::assertSame($age, $storage->get($state)->maxAge);
            try {
                $client->callback('https://rp.test/login?code=code&state=' . $state);
                self::assertNotSame(60, $age);
            } catch (OAuth2Error $e) {
                self::assertSame(60, $age);
                self::assertSame('login_required', $e->error->value);
                self::assertTrue($e->upstream);
                self::assertSame('server_error', OAuth2Error::atBoundary($e)->error->value);
            }
        }
    }

    public function testNativeIdTokenPolicy(): void
    {
        $issuer = 'https://as.test';
        $create = fn(array $allowed) => new DirectClient($this->http, $this->clock, null, $issuer, 'rp', null, endpoints: ['jwks' => self::FIXED['jwks']], idTokenAlgorithms: $allowed);
        if (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000) {
            $this->refused(fn() => $create(['ML-DSA-44']));
            return;
        }
        $key = SigningKey::generate(Udibo\OAuth2\SigningAlgorithm::MlDsa44);
        $this->transport->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], json_encode(['keys' => [$key->publicJwk()]])));
        $jwt = $key->sign((object) ['iss' => $issuer,'aud' => 'rp','iat' => 980,'exp' => 1500,'sub' => 'user']);
        self::assertSame('user', $create(['ML-DSA-44'])->verifyIdToken($jwt)->sub);
        $this->expectException(OAuth2Error::class);
        $this->client()->verifyIdToken($jwt);
    }

    public function testUtf16SessionIdUnits(): void
    {
        $key = json_decode(file_get_contents('../conformance/vectors/jws.json'))->keys->{'es256-a'};
        $signer = new SigningKey($key);
        unset($key->d);
        $this->transport->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], json_encode(['keys' => [$key]])));
        $verifier = new Udibo\OAuth2\Client\IdTokenVerifier($this->http, $this->clock, 'https://as.test', 'rp');
        // spec/text.yaml length-units. One supplementary code point is two UTF-16 units.
        $limit = str_repeat("\u{10000}", 256);
        foreach ([$limit,$limit . 'a'] as $sid) {
            $token = $signer->sign((object) ['iss' => 'https://as.test','aud' => 'rp','iat' => 980,'exp' => 1500,'sub' => 'user','sid' => $sid]);
            [$subject,$recorded] = $verifier->identity($token, 'https://as.test/keys', null, ['ES256']);
            self::assertSame('user', $subject);
            self::assertSame($sid === $limit ? $sid : null, $recorded?->expose());
        }
    }

    public function testSessionObserverAndProviderSessionRetention(): void
    {
        $key = json_decode(file_get_contents('../conformance/vectors/jws.json'))->keys->{'es256-a'};
        $signer = new SigningKey($key);
        unset($key->d);
        $claims = (object) ['iss' => 'https://as.test','aud' => 'rp','iat' => 980,'exp' => 1500,'sub' => 'user','sid' => 'provider-id'];
        $jwt = $signer->sign($claims);
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) use ($jwt, $key) {
            return new Response(200, [], json_encode(match ($request->getUri()->getPath()) {
                '/keys' => ['keys' => [$key]],
                '/token' => ['access_token' => 'access','refresh_token' => 'refresh','token_type' => 'Bearer','id_token' => $jwt->expose()],
            }));
        });
        $events = [];
        $logger = $this->createMock(Psr\Log\LoggerInterface::class);
        $logger->expects(self::atLeastOnce())->method('warning')->willThrowException(new RuntimeException());
        $observe = static function ($event) use (&$events) {
            $events[] = $event->value;
            throw new RuntimeException('observer');
        };
        $client = new DirectClient(
            $this->http,
            $this->clock,
            new MemoryAuthRequestStorage($this->clock),
            'https://as.test',
            'rp',
            'https://rp.test/login',
            endpoints: self::FIXED + ['end_session' => 'https://as.test/end?app=1'],
            onEvent: $observe,
            logger: $logger,
        );
        $tokens = $client->pollDeviceToken(new Secret('device'));
        self::assertTrue($tokens->providerSession->matches('provider-id'));
        $refreshed = $client->refresh($tokens);
        self::assertSame($tokens->providerSession, $refreshed->providerSession);
        $cleared = false;
        $result = $client->logout($refreshed, static function () use (&$cleared) {
            $cleared = true;
        }, 'https://rp.test/logout');
        self::assertTrue($cleared);
        self::assertSame(['authenticated','token_refreshed','logged_out'], $events);
        self::assertStringContainsString('app=1&id_token_hint=', $result->url->expose());
        self::assertStringNotContainsString($jwt->expose(), json_encode($result));
        self::assertStringContainsString('client_id=rp', $client->endSession($jwt, includeClientId: true)->url->expose());
        self::assertSame('https://as.test/end?app=1', $client->endSession(null)->url->expose());
        self::assertNull($this->client()->endSession(null)->url);
        self::assertNull($this->client(self::FIXED + ['end_session' => 'https://as.test/end?client_id=duplicate'])->endSession(null)->url);
    }

    public function testClearFailureStillRunsApplicationCleanupAndRevocation(): void
    {
        $pending = $this->createMock(Udibo\OAuth2\Store\AuthRequestStorageInterface::class);
        $pending->expects(self::once())->method('clear')->willThrowException(new RuntimeException('storage'));
        $transport = $this->createMock(ClientInterface::class);
        $transport->expects(self::once())->method('sendRequest')->willReturn(new Response(200));
        $http = new ClientHttp($transport, $this->factory, $this->factory);
        $events = [];
        $observer = static function ($event) use (&$events) {
            $events[] = $event;
        };
        $client = new DirectClient(
            $http,
            $this->clock,
            $pending,
            'https://as.test',
            'rp',
            'https://rp.test/login',
            endpoints: self::FIXED + ['revocation' => 'https://as.test/revoke'],
            onEvent: $observer,
        );
        $cleared = false;
        try {
            $client->logout(new TokenBundle(new Secret('access'), 'Bearer', refreshToken: new Secret('refresh')), static function () use (&$cleared) {
                $cleared = true;
            });
            self::fail('Expected pending storage failure');
        } catch (RuntimeException $error) {
            self::assertSame('storage', $error->getMessage());
        }
        self::assertTrue($cleared);
        self::assertSame([], $events);
    }
}
