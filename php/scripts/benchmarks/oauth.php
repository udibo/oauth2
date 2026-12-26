<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response,ServerRequest};
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface};
use Udibo\OAuth2\{Secret,User,ClientRegistration,GrantType,Token,RefreshToken,AuthorizationCode,OAuth2Error};
use Udibo\OAuth2\Client\{ClientHttp,DpopProof,TokenBundle};
use Udibo\OAuth2\Resource\{JwksTokenReader,ResourceServer,TokenProjection,DpopVerifier};
use Udibo\OAuth2\Crypto\{SigningKey,Jwk,Der};
use Udibo\OAuth2\Testing\{ManualClock,MemoryAuthorizationServer};
use Udibo\OAuth2\Store\MemoryDpopReplayStore;
use Udibo\OAuth2\Bff\{EncryptedCookieSessionStore,SessionData};
use Udibo\OAuth2\Identity\Pbkdf2PasswordHasher;

$start = hrtime(true);
require __DIR__ . '/../../vendor/autoload.php';
if (($argv[1] ?? '') === 'import') {
    class_exists(ResourceServer::class);
    echo hrtime(true) - $start;
    exit;
}
const ISSUER = 'https://auth.example.com';
const API = 'https://api.example.com';
function fresh(): string
{
    return Jwk::encode(random_bytes(32));
}

function grant(string $case, int $n, ManualClock $clock): Closure
{
    $app = new ClientRegistration('client-1', [GrantType::AuthorizationCode, GrantType::RefreshToken, GrantType::ClientCredentials], [API . '/cb']);
    $user = new User('user-1', 'bench');
    $issuer = new MemoryAuthorizationServer(new Psr17Factory(), $clock, ISSUER, [[$user, new Secret('password')]], [[$app, new Secret('secret'), 'user-1']]);
    $requests = [];
    for ($i = 0;$i < $n;$i++) {
        $value = fresh();
        $form = ['grant_type' => 'client_credentials'];
        if ($case === 'code') {
            $verifier = fresh();
            $issuer->tokens->authorizationCodes()->save(new AuthorizationCode(new Secret($value), $clock->now()->modify('+600 seconds'), $app, $user, challenge: Jwk::encode(hash('sha256', $verifier, true)), challengeMethod: 'S256'));
            $form = ['grant_type' => 'authorization_code', 'code' => $value, 'code_verifier' => $verifier];
        } elseif ($case === 'refresh') {
            $issuer->tokens->saveRefreshToken(new RefreshToken(new Token(new Secret(fresh()), $app, $user), new Secret($value), familyId: fresh(), familyCreatedAt: $clock->now()));
            $form = ['grant_type' => 'refresh_token', 'refresh_token' => $value];
        }
        $requests[] = new ServerRequest('POST', ISSUER . '/oauth2/token', ['Authorization' => 'Basic ' . base64_encode('client-1:secret'), 'Content-Type' => 'application/x-www-form-urlencoded'], http_build_query($form));
    }
    return static function (int $i) use ($issuer, $requests) {
        $response = $issuer->server->handle($requests[$i]);
        if ($response->getStatusCode() !== 200) {
            throw new RuntimeException('Grant refused ' . $response->getStatusCode());
        }
    };
}

function signature(stdClass $jwk, Secret $token): Closure
{
    [$a,$b,$sig] = explode('.', $token->expose());
    $der = Der::ec('P-256', Jwk::decode($jwk->x), Jwk::decode($jwk->y));
    $key = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n");
    $input = $a . '.' . $b;
    $signature = Der::signature(Jwk::decode($sig), 32);
    return static function () use ($input, $signature, $key) {
        if (openssl_verify($input, $signature, $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new RuntimeException('Signature verification failed');
        }
    };
}

function prepare(string $case, int $n): Closure
{
    $clock = new ManualClock(new DateTimeImmutable());
    if (in_array($case, ['code', 'refresh', 'credentials'], true)) {
        return grant($case, $n, $clock);
    }
    if ($case === 'password') {
        $hasher = new Pbkdf2PasswordHasher();
        return static fn() => $hasher->hash(new Secret('benchmark'));
    }
    if ($case === 'cookie') {
        $store = new EncryptedCookieSessionStore(new Secret(fresh()), 'bench', $clock);
        $data = new SessionData(new TokenBundle(new Secret('access'), 'Bearer', refreshToken: new Secret('refresh')), $clock->now(), $clock->now(), (object) ['sub' => 'user-1']);
        $cookie = $store->create($data)->expose();
        return static fn() => $store->update($cookie, $store->read($cookie));
    }
    $key = SigningKey::generate();
    $now = $clock->now()->getTimestamp();
    $claims = (object) ['iss' => ISSUER, 'aud' => API, 'client_id' => 'client-1', 'sub' => 'user-1', 'iat' => $now - 60, 'exp' => $now + ($case === 'expired' ? -45 : 3600), 'jti' => 'token-1', 'scope' => 'read write'];
    $proof = new DpopProof(DpopProof::generateKey());
    if ($case === 'dpop') {
        $header = explode('.', $proof->sign('GET', API . '/', $clock)->expose())[0];
        $claims->cnf = (object) ['jkt' => Jwk::thumbprint(json_decode(Jwk::decode($header))->jwk)];
    }
    $token = $key->sign($claims, 'at+jwt');
    if ($case === 'signature') {
        return signature($key->publicJwk(), $token);
    }
    $transport = new class ($key->publicJwk()) implements ClientInterface {
        public int $calls = 0;
        public function __construct(private readonly stdClass $jwk) {}
        public function sendRequest(RequestInterface $request): ResponseInterface
        {
            if (++$this->calls !== 1) {
                throw new RuntimeException('Unexpected reload');
            }
            return new Response(200, [], json_encode(['keys' => [$this->jwk]], JSON_THROW_ON_ERROR));
        }
    };
    $factory = new Psr17Factory();
    $reader = new JwksTokenReader(new ClientHttp($transport, $factory, $factory), $clock, ISSUER, API, ISSUER . '/jwks', TokenProjection::standard());
    $reader->getToken($token->expose());
    if ($transport->calls !== 1) {
        throw new RuntimeException('Expected JWKS load');
    }
    $dpop = $case === 'dpop' ? new DpopVerifier($clock, new MemoryDpopReplayStore($clock)) : null;
    $server = new ResourceServer($reader, $clock, $factory, $factory, dpop: $dpop, origin: API);
    $inputs = [];
    for ($i = 0;$i < $n;$i++) {
        $headers = match ($case) {
            'missing' => [],
            'broken' => ['Authorization' => 'Bearer broken'],
            'dpop' => ['Authorization' => 'DPoP ' . $token->expose(), 'DPoP' => $proof->sign('GET', API . '/', $clock, $token)->expose()],
            default => ['Authorization' => 'Bearer ' . $token->expose()],
        };
        $inputs[] = new ServerRequest('GET', API . '/', $headers);
    }
    $expected = match ($case) {
        'missing' => 'access_denied','expired','broken' => 'invalid_token',default => null,
    };
    return static function (int $i) use ($server, $inputs, $expected, $transport) {
        try {
            $server->authenticate($inputs[$i]);
        } catch (OAuth2Error $e) {
            if ($e->error->value !== $expected) {
                throw $e;
            }
            return;
        } finally {
            if ($transport->calls !== 1) {
                throw new RuntimeException('Unexpected JWKS fetch');
            }
        }
        if ($expected !== null) {
            throw new RuntimeException('Invalid credential accepted');
        }
    };
}
function batch(string $case, int $n): float
{
    if ($case === 'load') {
        $samples = [];
        for ($i = 0;$i < 7;$i++) {
            $result = shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' import');
            if (!is_numeric($result)) {
                throw new RuntimeException('Import failed');
            }
            $samples[] = (float) $result;
        }
        sort($samples);
        return $samples[3];
    }
    $op = prepare($case, $n);
    $start = hrtime(true);
    for ($i = 0;$i < $n;$i++) {
        $op($i);
    }
    return (hrtime(true) - $start) / $n;
}
$cases = explode(' ', 'bearer signature dpop code refresh credentials cookie missing broken expired password load memory');
foreach (array_slice($argv, 1) ?: $cases as $case) {
    if (!in_array($case, $cases, true)) {
        throw new InvalidArgumentException();
    }
    if ($case === 'memory') {
        $op = prepare('bearer', 1);
        for ($i = -10000;$i <= 100000;$i++) {
            if ($i >= 0 && $i % 10000 === 0) {
                gc_collect_cycles();
                echo "$i " . memory_get_usage() . "\n";
            }
            if ($i < 100000) {
                $op(0);
            }
        }
        continue;
    }
    $n = match ($case) {
        'password' => 2,'missing','broken' => 10000,'dpop' => 400,default => 1000,
    };
    if (getenv('OAUTH_PROFILE')) {
        batch($case, min($n, 100));
        echo "$case ok\n";
        continue;
    }
    batch($case, $n);
    $last = batch($case, $n);
    for ($round = 0;$round < 30;$round++) {
        $ns = batch($case, $n);
        echo "$case $last $ns\n";
        if (abs($ns / $last - 1) < 0.05) {
            echo "mean $case " . (2e9 / ($ns + $last)) . "\n";
            break;
        }
        $last = $ns;
    }
    if ($round === 30) {
        throw new RuntimeException("Unstable $case");
    }
}
