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

final class ClientAdapterTest extends TestCase
{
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
        try {
            $fn();
            self::fail('Expected adapter refusal');
        } catch (InvalidArgumentException|RuntimeException|LogicException $e) {
            self::assertNotSame('', $e->getMessage());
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
        $check = fn() => $verify->subject($jwt, self::FIXED['jwks'], null, ['ES256']);
        self::assertSame('subject', $check());
        self::assertSame('subject', $check());
        $this->clock->advance(1);
        $this->refused($check);
    }
}
