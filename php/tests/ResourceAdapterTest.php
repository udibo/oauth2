<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response,ServerRequest};
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{BasicAuth,ClientRegistration,OAuth2Error,Scope,Secret,Token,TokenConfirmation};
use Udibo\OAuth2\Client\{ClientHttp,DpopProof};
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Resource\{AuthenticatedContext,CombinedTokenReader,DpopVerifier,IntrospectionTokenReader,JwksTokenReader,ResourceContext,ResourceServer,TokenProjection};
use Udibo\OAuth2\Store\{MemoryDpopReplayStore,TokenReaderInterface};
use Udibo\OAuth2\Testing\ManualClock;

final class ResourceAdapterTest extends TestCase
{
    private Psr17Factory $factory;
    private ManualClock $clock;
    private stdClass $suite;
    private ClientInterface $transport;
    private ClientHttp $http;
    private DpopVerifier $verifier;
    private RequestHandlerInterface $next;

    protected function setUp(): void
    {
        $this->suite = json_decode(file_get_contents('../conformance/vectors/jws.json'));
        $this->clock = new ManualClock(new DateTimeImmutable('@' . $this->suite->now));
        $this->factory = new Psr17Factory();
        $this->transport = $this->createStub(ClientInterface::class);
        $this->http = new ClientHttp($this->transport, $this->factory, $this->factory, 5000);
        $this->verifier = new DpopVerifier($this->clock, new MemoryDpopReplayStore($this->clock));
        $this->next = $this->createStub(RequestHandlerInterface::class);
        $this->next->method('handle')->willReturnCallback(static function ($request) {
            $context = $request->getAttribute(AuthenticatedContext::class);
            self::assertInstanceOf(AuthenticatedContext::class, $context);
            return new Response(200, [], (string) $context->token->scope);
        });
    }

    private function jwks(?array $algorithms = null, int $stale = 86400): JwksTokenReader
    {
        return new JwksTokenReader($this->http, $this->clock, $this->suite->issuer, $this->suite->audience, 'https://as.test/keys', TokenProjection::standard(), $algorithms, 0, maxStaleSeconds: $stale);
    }

    private function introspection(string $secret = 'credential'): IntrospectionTokenReader
    {
        return new IntrospectionTokenReader($this->http, 'https://as.test/inspect', new BasicAuth('resource', new Secret($secret)), TokenProjection::standard());
    }

    private function server($reader, ?DpopVerifier $proof = null, ?string $origin = null, ?Scope $scope = null, int $limit = 16384): ResourceServer
    {
        return new ResourceServer($reader, $this->clock, $this->factory, $this->factory, $scope, dpop: $proof, origin: $origin, maxTokenBodyBytes: $limit, problemDetails: true);
    }

    private function refused(Closure $operation): void
    {
        try {
            $operation();
            self::fail('Expected refusal');
        } catch (InvalidArgumentException|OAuth2Error $error) {
            self::assertNotSame('', $error instanceof OAuth2Error ? $error->error->value : $error->getMessage());
        }
    }

    public function testKeySetFetchGivesUpAfterFiveSeconds(): void
    {
        foreach ([4_999 => true, 5_000 => false] as $elapsedMs => $accepted) {
            $ticks = 0;
            $keys = json_encode(['keys' => []]);
            $transport = $this->createStub(ClientInterface::class);
            $transport->method('sendRequest')->willReturnCallback(static function () use (&$ticks, $elapsedMs, $keys) {
                $ticks += $elapsedMs * 1_000_000;
                return new Response(200, [], $keys);
            });
            $http = new ClientHttp($transport, $this->factory, $this->factory, monotonicNanoseconds: static function () use (&$ticks): int {
                return $ticks;
            });
            $reader = new JwksTokenReader($http, $this->clock, $this->suite->issuer, $this->suite->audience, 'https://as.test/keys', TokenProjection::standard());
            $token = rtrim(strtr(base64_encode('{"alg":"RS256","typ":"at+jwt"}'), '+/', '-_'), '=') . '.e30.c2ln';
            try {
                self::assertNull($reader->getToken($token));
                self::assertTrue($accepted);
            } catch (OAuth2Error $error) {
                self::assertFalse($accepted);
                self::assertSame('temporarily_unavailable', $error->error->value);
            }
        }
    }

    public function testInvalidAdapterConfiguration(): void
    {
        $this->refused(fn() => $this->jwks(['none']));
        $this->refused(fn() => $this->jwks(stale: 1));
        $this->refused(fn() => new JwksTokenReader($this->http, $this->clock, $this->suite->issuer, $this->suite->audience, 'https://as.test/keys', TokenProjection::standard(), fetchTimeoutMs: 0));
        $this->refused(fn() => $this->introspection(''));
        $this->refused(fn() => $this->server($this->jwks(), $this->verifier));
        $this->refused(fn() => $this->server(fn() => null, origin: 'https://rp.test'));
        $this->refused(fn() => $this->server($this->jwks(), limit: 0));
        $this->refused(fn() => new DpopVerifier($this->clock, new MemoryDpopReplayStore($this->clock), -1));
        $this->refused(fn() => $this->verifier->verify(new Secret('not a jwt'), 'GET', 'https://rp.test/'));
    }

    public function testJwsVectorsWithPsrTransport(): void
    {
        foreach ($this->suite->keys as $key) {
            unset($key->d,$key->p,$key->q,$key->dp,$key->dq,$key->qi);
        }
        $this->transport->method('sendRequest')->willReturn(new Response(200, [], json_encode(['keys' => array_values((array) $this->suite->keys)])));
        $reader = $this->jwks();
        foreach ($this->suite->verify as $row) {
            self::assertSame($row->accepted, $reader->getToken($row->token) !== null, $row->name);
        }
        self::assertNull($reader->getToken('not.a.jwt'));
        self::assertNull($reader->getToken('opaque'));
    }

    public function testPsrKeyFetchOutages(): void
    {
        $key = $this->suite->keys->{'es256-a'};
        unset($key->d);
        $access = (new Udibo\OAuth2\Crypto\SigningKey(json_decode(file_get_contents('../conformance/vectors/jws.json'))->keys->{'es256-a'}))->sign($this->suite->sign[0]->payload, 'at+jwt')->expose();
        $this->transport->method('sendRequest')->willReturn(new Response(200, [], json_encode(['keys' => [$key]])), new Response(200, [], '{}'), new Response(503, [], '{}'));
        $reader = $this->jwks(stale: 900);
        self::assertNotNull($reader->getToken($access));
        $this->clock->advance(601);
        self::assertNotNull($reader->getToken($access));
        $this->clock->advance(301);
        $this->refused(fn() => $reader->getToken($access));
        $this->refused(fn() => $reader->getToken($access));
    }

    public function testPsrIntrospectionProjection(): void
    {
        $claims = (object) ['client_id' => 'service','sub' => 'service','active' => true,'token_type' => 'Bearer','scope' => '0','roles' => ['admin',2],'permissions' => ['read'],'org_id' => 'org','org_roles' => ['member'],'act' => (object) ['sub' => 's','client_id' => 'c']];
        $this->transport->method('sendRequest')->willReturnCallback(static function ($request) use ($claims) {
            self::assertSame('POST', $request->getMethod());
            self::assertSame('token=a.b.c&token_type_hint=access_token', (string) $request->getBody());
            return new Response(200, [], json_encode($claims));
        });
        $reader = new CombinedTokenReader($this->jwks(), $this->introspection());
        self::assertNull($reader->getToken(''));
        self::assertNull($this->introspection()->getToken(''));
        $context = new AuthenticatedContext($reader->getToken('a.b.c'));
        self::assertNull($context->token->user);
        self::assertTrue($context->hasRole('admin'));
        self::assertTrue($context->hasPermission('read'));
        self::assertSame(['member'], $context->organizationRoles);
        self::assertSame('s', $context->token->actor->sub);
        foreach (['active' => 1,'token_type' => 'DPoP','exp' => 'bad','scope' => 3,'client_id' => '','cnf' => null,'act' => []] as $field => $bad) {
            $saved = $claims->$field ?? null;
            $claims->$field = $bad;
            self::assertNull($reader->getToken('a.b.c'), $field);
            if ($saved === null) {
                unset($claims->$field);
            } else {
                $claims->$field = $saved;
            }
        }
        $claims->cnf = (object) ['jkt' => 'test'];
        self::assertSame('test', $reader->getToken('a.b.c')->confirmation->jkt);
        unset($claims->scope);
        $claims->scp = ['a','b'];
        self::assertSame('a b', (string) TokenProjection::standard()->from('a', $claims, true)->scope);
        $claims->scp = [];
        self::assertSame([], TokenProjection::standard()->from('a', $claims, true)->scope?->tokens);
        $claims->scope = '';
        $claims->scp = ['admin'];
        self::assertSame([], TokenProjection::standard()->from('a', $claims, true)->scope?->tokens);
        unset($claims->scope);
        $claims->scp = [1];
        self::assertNull(TokenProjection::standard()->from('a', $claims, true));
    }

    public function testPsrFailureBoundary(): void
    {
        $this->transport->method('sendRequest')->willReturn(new Response(401, [], '{"error":"invalid_client"}'));
        $request = new ServerRequest('GET', 'https://rp.test/', ['Authorization' => 'Bearer opaque']);
        $response = $this->server($this->introspection())->process($request, $this->next);
        self::assertSame(500, $response->getStatusCode());
        self::assertStringNotContainsString('invalid_client', (string) $response->getBody());
    }

    public function testPsrFormPositionAndScope(): void
    {
        $reader = $this->createStub(TokenReaderInterface::class);
        $reader->method('getToken')->willReturn(new Token(new Secret('a'), new ClientRegistration('client'), scope: new Scope('read')));
        $request = new ServerRequest('POST', 'https://rp.test/', ['Content-Type' => 'application/x-www-form-urlencoded'], 'x=1&access_token=a');
        $request->getBody()->seek(3);
        $resolve = static fn() => new ResourceContext($reader);
        $response = $this->server($resolve)->process($request, $this->next);
        self::assertSame('read', (string) $response->getBody());
        self::assertSame(3, $request->getBody()->tell());
        $refused = $this->server($reader, scope: new Scope('write'))->process($request, $this->next);
        self::assertSame(403, $refused->getStatusCode());
        self::assertStringContainsString('scope="write"', $refused->getHeaderLine('WWW-Authenticate'));
        self::assertSame(401, $this->server($reader, limit: 1)->process($request, $this->next)->getStatusCode());
        $repeated = $request->withBody($this->factory->createStream('access_token=a&access_token=b'));
        self::assertSame(400, $this->server($reader)->process($repeated, $this->next)->getStatusCode());
    }

    public function testUtf16ProofIdUnits(): void
    {
        $key = DpopProof::generateKey();
        $url = 'https://rp.test/items';
        [$header,$body] = explode('.', (new DpopProof($key))->sign('GET', $url, $this->clock)->expose());
        $claims = json_decode(Jwk::decode($body));
        // spec/text.yaml length-units. PHP byte and code point counts both differ.
        $limit = str_repeat("\u{10000}", 128);
        foreach ([$limit,$limit . 'a'] as $id) {
            $claims->jti = $id;
            $input = $header . '.' . Jwk::encode(json_encode($claims, JSON_THROW_ON_ERROR));
            self::assertTrue(openssl_sign($input, $signature, $key, 'sha256'));
            $proof = new Secret($input . '.' . Jwk::encode(Udibo\OAuth2\Crypto\Der::rawSignature($signature)));
            try {
                $thumbprint = $this->verifier->verify($proof, 'GET', $url);
                self::assertNotSame('', $thumbprint);
                self::assertSame($limit, $id);
            } catch (OAuth2Error $error) {
                self::assertSame(Udibo\OAuth2\ErrorCode::InvalidDpopProof, $error->error);
                self::assertNotSame($limit, $id);
            }
        }
    }

    public function testPsrProofKeyAndReplay(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC,'curve_name' => 'prime256v1']);
        $signer = new DpopProof($key);
        $access = new Secret('a');
        $proof = $signer->sign('GET', 'https://rp.test/items', $this->clock, $access);
        $jwk = json_decode(Jwk::decode(explode('.', $proof->expose())[0]))->jwk;
        $reader = $this->createStub(TokenReaderInterface::class);
        $reader->method('getToken')->willReturn(new Token($access, new ClientRegistration('client'), confirmation: new TokenConfirmation(Jwk::thumbprint($jwk))));
        $server = $this->server($reader, $this->verifier, 'https://rp.test');
        $request = new ServerRequest('GET', 'http://internal/items?x=0', ['Authorization' => 'DPoP a','DPoP' => $proof->expose()]);
        self::assertSame(200, $server->process($request, $this->next)->getStatusCode());
        self::assertSame(401, $server->process($request, $this->next)->getStatusCode());
        self::assertSame(401, $server->process($request->withoutHeader('DPoP'), $this->next)->getStatusCode());
        self::assertSame(401, $server->process($request->withHeader('Authorization', 'Bearer a'), $this->next)->getStatusCode());
        $this->refused(fn() => $this->verifier->verify($proof, 'GET', 'bad'));
        $this->refused(fn() => $this->verifier->verify($proof, 'GET', 'https://rp.test/other'));
        $this->refused(fn() => $this->verifier->verify(new Secret('e30.e30.invalid'), 'GET', 'https://rp.test/'));
    }
}
