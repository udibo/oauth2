<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\{Absent, Expiry, Secret};
use Udibo\OAuth2\Crypto\{Der, Jwk, SigningKey, VerificationKey};
use Udibo\OAuth2\Testing\ManualClock;

final class CryptoAdapterTest extends TestCase
{
    private function suite(): stdClass
    {
        return json_decode(file_get_contents('../conformance/vectors/jws.json'), flags: JSON_THROW_ON_ERROR);
    }

    public function testExpiry(): void
    {
        $date = static fn(int $ms) => new DateTimeImmutable('@' . ($ms / 1000));
        $data = $this->suite();
        $private = $data->keys->{'es256-a'};
        $key = new SigningKey($private);
        unset($private->d);
        $public = new VerificationKey($private, 'ES256');
        foreach (Yaml::parseFile('../spec/expiry.yaml')['cases'] as $row) {
            $now = $date($row['now_ms']);
            $skew = $row['skew_seconds'] ?? 0;
            if ($row['kind'] === 'stored') {
                self::assertSame($row['expired'], Expiry::stored($date($row['expires_at_ms']), $now, $skew));
            } else {
                self::assertSame($row['kind'], 'jwt');
                $exp = array_key_exists('exp', $row) ? $row['exp'] : Absent::Value;
                self::assertSame($row['expired'], Expiry::jwt($exp, $now->getTimestamp(), $row['required'] ?? true, $skew));
                if ($skew !== 0) {
                    continue;
                }
                $claims = clone $data->sign[0]->payload;
                if ($exp === Absent::Value) {
                    unset($claims->exp);
                } else {
                    $claims->exp = $exp;
                }
                $jwt = $key->sign($claims, 'at+jwt');
                $clock = new ManualClock($now);
                self::assertSame($exp !== Absent::Value && $row['expired'], $public->verify($jwt, $clock) === null);
                self::assertSame($exp === Absent::Value || $row['expired'], $public->accessToken($jwt, $clock, $data->issuer, $data->audience) === null);
            }
        }
        self::assertFalse(Expiry::stored(null, $date(0)));
    }

    public function testOpenSslKeyRefusals(): void
    {
        $keys = $this->suite()->keys;
        $rsa = $keys->{'rs256-a'};
        $ec = $keys->{'es256-a'};
        $this->refused(static fn() => new SigningKey((object) (['d' => $keys->{'es256-b'}->d] + (array) $ec)));
        foreach (['d', 'dp', 'dq', 'p', 'q', 'qi'] as $field) {
            $this->refused(static fn() => new SigningKey((object) ([$field => $keys->{'rs256-b'}->{$field}] + (array) $rsa)));
            $this->refused(static fn() => new SigningKey((object) ([$field => 'AQ'] + (array) $rsa)));
        }
        foreach (['alg' => 'none', 'kid' => 1, 'd' => 'AA', 'key_ops' => ['verify'], 'use' => 'enc', 'ext' => false,
            'x' => 'AA', 'y' => $keys->{'es256-b'}->y, 'crv' => 'P-521'] as $name => $value) {
            $this->refused(static fn() => new SigningKey((object) ([$name => $value] + (array) $ec)));
        }
        foreach (['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as $alg) {
            $this->refused(static fn() => new SigningKey((object) ['kty' => 'AKP', 'alg' => $alg]));
            $this->refused(static fn() => new VerificationKey((object) ['kty' => 'AKP', 'alg' => $alg], $alg));
        }
        $this->refused(static fn() => new VerificationKey($rsa, 'RS256'));
        $this->refused(static fn() => new VerificationKey((object) [], 'none'));
        $this->refused(static fn() => new VerificationKey((object) ['kty' => 'RSA', 'n' => 'AQ', 'e' => 'AQAB'], 'RS256'));
        $this->refused(static fn() => Jwk::decode(''));
        $this->refused(static fn() => Der::signature('bad', 32));
        $this->refused(static fn() => Der::ec('unknown', '', ''));
        self::assertNotSame('', Jwk::thumbprint((object) ['kty' => 'AKP', 'alg' => 'ML-DSA-44', 'pub' => 'AQ']));
    }

    private function refused(callable $import): void
    {
        try {
            $import();
            self::fail('Invalid key accepted');
        } catch (InvalidArgumentException $e) {
            self::assertNotSame('', $e->getMessage());
        }
    }

    public function testOpenSslMlDsaProvider(): void
    {
        $this->refused(static fn() => Der::mlDsa('unknown', '', false));
        foreach (['ML-DSA-44' => 1312, 'ML-DSA-65' => 1952, 'ML-DSA-87' => 2592] as $alg => $length) {
            $this->refused(static fn() => Der::mlDsa($alg, 'invalid', true));
            $seed = random_bytes(32);
            $der = Der::mlDsa($alg, $seed, true);
            $template = Der::mlDsa($alg, str_repeat("\0", $length), false);
            self::assertSame(54, strlen($der));
            self::assertSame(str_repeat("\0", $length), Der::mlDsaPublicBytes($alg, base64_encode($template)));
            foreach ([null,'%%%',base64_encode("x" . $template)] as $badPem) {
                try {
                    Der::mlDsaPublicBytes($alg, $badPem);
                    self::fail();
                } catch (RuntimeException) {
                    $this->addToAssertionCount(1);
                }
            }
            $this->refused(static fn() => Der::mlDsaPublicBytes('unknown', ''));

            $jwk = (object) ['alg' => $alg, 'kty' => 'AKP', 'priv' => Jwk::encode($seed), 'pub' => Jwk::encode(str_repeat("\0", $length))];
            if (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000) {
                $this->refused(static fn() => new SigningKey($jwk));
                continue;
            }
            $private = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n");
            $pem = openssl_pkey_get_details($private)['key'];
            $spki = base64_decode(preg_replace('/-----.*?-----/', '', $pem), true);
            self::assertSame(substr($template, 0, -$length), substr($spki, 0, -$length));
            $jwk->pub = Jwk::encode(substr($spki, -$length));
            $token = (new SigningKey($jwk))->sign((object) ['a' => 1]);
            $jwk->priv = Jwk::encode(random_bytes(32));
            $this->refused(static fn() => new SigningKey($jwk));
            unset($jwk->priv);
            $key = new VerificationKey($jwk, $alg);
            self::assertSame(1, $key->verify($token, new ManualClock(new DateTimeImmutable('@0')))->a);
        }
    }

    public function testOpenSslPssPadding(): void
    {
        // Node crypto.sign with rs256-a, payload {}, digest-length and zero-length salts.
        $rsa = $this->suite()->keys->{'rs256-a'};
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        foreach (json_decode(file_get_contents(__DIR__ . '/openssl-pss.json'), flags: JSON_THROW_ON_ERROR) as $alg => [$valid, $wrongSalt]) {
            $key = new VerificationKey((object) ['kty' => 'RSA', 'n' => $rsa->n, 'e' => $rsa->e], $alg);
            self::assertEquals(new stdClass(), $key->verify(new Secret($valid), $clock));
            foreach ([$wrongSalt, str_replace('.e30.', '.W10.', $valid), substr($valid, 0, -2), explode('.', $valid)[0] . '.e30.' . Jwk::encode(str_repeat("\0", 256))] as $token) {
                self::assertNull($key->verify(new Secret($token), $clock));
            }
        }
    }

    public function testObjectMode(): void
    {
        $suite = $this->suite();
        $jwk = $suite->keys->{'es256-a'};
        $key = new SigningKey($jwk);
        unset($jwk->d);
        $public = new VerificationKey($jwk, 'ES256');
        $clock = new ManualClock(new DateTimeImmutable('@' . $suite->now));
        $claims = $suite->sign[0]->payload;
        $claims->act = (object) ['sub' => 'a', 'client_id' => 'b'];
        $read = static fn() => $public->accessToken($key->sign($claims, 'at+jwt'), $clock, $suite->issuer, $suite->audience);
        self::assertEquals($claims, $read());
        $claims->act = [];
        self::assertNull($read());
        unset($claims->act);
        $claims->cnf = [];
        self::assertNull($read());
    }

    public function testOpenSslVerificationOnlyKeys(): void
    {
        $rsa = $this->suite()->keys->{'rs256-a'};
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        foreach (['RS384', 'RS512'] as $alg) {
            $key = new VerificationKey((object) ['kty' => 'RSA', 'n' => $rsa->n, 'e' => $rsa->e], $alg);
            self::assertNull($key->verify(new Secret('bad'), $clock));
        }
        foreach ([['ES384', 'P-384', 'secp384r1', 48], ['ES512', 'P-521', 'secp521r1', 66]] as [$alg, $crv, $curve, $size]) {
            $details = openssl_pkey_get_details(openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]))['ec'];
            $x = Jwk::encode(str_pad($details['x'], $size, "\0", STR_PAD_LEFT));
            $y = Jwk::encode(str_pad($details['y'], $size, "\0", STR_PAD_LEFT));
            $key = new VerificationKey((object) ['kty' => 'EC', 'crv' => $crv, 'x' => $x, 'y' => $y], $alg);
            self::assertNull($key->verify(new Secret('bad'), $clock));
        }
    }
}
