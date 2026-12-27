<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{BcryptVerifier,NativePasswordVerifier};
use Udibo\OAuth2\Identity\{Argon2Verifier,ScryptVerifier};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Crypto\{Password, RecoveryCode, Totp};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/VectorRows.php';

final class PasswordTest extends TestCase
{
    public static function nativeRows(): iterable
    {
        foreach (VectorRows::load('password-credentials', 'cases') as $id => [$row]) {
            yield $id => [$row];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nativeRows')]
    public function testNativeCredentials(stdClass $row): void
    {
        $c = $row->credential;
        $p = $c->params;
        $credential = new \Udibo\OAuth2\Identity\PasswordCredential(new Secret($c->hash), $c->salt, new \Udibo\OAuth2\Identity\PasswordHashParams($p->algorithm, $p->iterations, $p->settings ?? null));
        self::assertTrue((new \Udibo\OAuth2\Identity\MixedPasswordHasher())->verify(new Secret($row->password), $credential));
    }

    public static function pbkdf2Rows(): iterable
    {
        foreach (VectorRows::load('pbkdf2', 'cases') as $id => [$row]) {
            yield $id => [$row];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('pbkdf2Rows')]
    public function testPbkdf2(stdClass $row): void
    {
        self::assertSame($row->hash, Password::pbkdf2(new Secret($row->password), $row->salt, $row->iterations)->expose());
    }

    public function testUnknownAccountHashUsesTheSameArgon2idParametersAsNewHashes(): void
    {
        $parameters = static fn(string $hash): string => explode('$', $hash)[3];
        $fresh = Password::hash(new Secret('a long example'))->expose();

        self::assertStringStartsWith('$argon2id$v=19$', Password::UNKNOWN_ACCOUNT_HASH);
        self::assertSame($parameters($fresh), $parameters(Password::UNKNOWN_ACCOUNT_HASH));
        self::assertFalse(sodium_crypto_pwhash_str_needs_rehash(Password::UNKNOWN_ACCOUNT_HASH, SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE));
    }

    public function testInvalidPbkdf2Iterations(): void
    {
        $this->expectException(InvalidArgumentException::class);
        Password::pbkdf2(new Secret('test'), 'salt', 0);
    }

    public static function phcRows(): iterable
    {
        foreach (VectorRows::load('phc', 'cases') as $id => [$row]) {
            yield $id => [$row];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('phcRows')]
    public function testPhc(stdClass $row): void
    {
        $result = Password::parsePhc(new Secret($row->input));
        if ($result === null) {
            self::assertNull($row->result);
        } else {
            $result['params'] = (object) $result['params'];
            self::assertEquals($row->result, (object) $result);
        }
    }

    public static function legacyFormatsRows(): iterable
    {
        foreach (VectorRows::load('legacy-password-hashes', 'bcrypt', 'argon2', 'scrypt') as $id => [$row, $kind]) {
            yield $id => [$row, $kind];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('legacyFormatsRows')]
    public function testLegacyFormats(stdClass $row, string $kind): void
    {
        $verifier = match ($kind) {
            'bcrypt' => new BcryptVerifier(),
            'argon2' => new Argon2Verifier(),
            'scrypt' => new ScryptVerifier(),
        };
        self::assertSame($kind, $verifier->id());

        $stored = new Secret($row->hash);
        $password = new Secret($row->password);
        self::assertTrue($verifier->canVerify($stored), $row->name);
        // The format vectors include empty input. The authentication boundary rejects it.
        $target = $kind === 'bcrypt' ? Password::class : NativePasswordVerifier::class;
        self::assertSame($row->matches, (new ReflectionMethod($target, 'matchesHash'))->invoke($kind === 'bcrypt' ? null : $verifier, $password, $stored), $row->name);
        self::assertSame($row->matches && $row->password !== '', $verifier->verify($password, $stored), $row->name);
        if ($kind === 'argon2' && !str_starts_with($row->hash, '$argon2d$')) {
            self::assertSame($row->matches, Password::verify($password, $stored), $row->name);
        }
    }

    public function testSodiumInterop(): void
    {
        $password = new Secret(bin2hex(random_bytes(24)));
        $hash = Password::hash($password);
        self::assertTrue(sodium_crypto_pwhash_str_verify($hash->expose(), $password->expose()));
        self::assertTrue(Password::verify($password, $hash));
        self::assertFalse(Password::verify($password, new Secret($hash->expose() . "\0garbage")));
        $this->expectException(InvalidArgumentException::class);
        Password::hash(new Secret(''));
    }

    public static function totpRows(): iterable
    {
        foreach (VectorRows::load('totp', 'cases') as $id => [$row]) {
            yield $id => [$row];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('totpRows')]
    public function testTotp(stdClass $row): void
    {
        $secret = isset($row->secret_hex) ? new Secret(hex2bin($row->secret_hex)) : Totp::decode($row->secret_base32);
        $clock = new ManualClock(new DateTimeImmutable('@' . $row->time));
        self::assertSame($row->code, Totp::code($secret, $clock, $row->digits, $row->period_seconds, $row->algorithm)->expose());
    }

    public function testGeneratedTotpBytesRequireExplicitAccess(): void
    {
        $key = Totp::generate();
        $print = print_r($key, true) . json_encode($key, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($key->secret->expose(), $print);
        self::assertStringNotContainsString($key->base32->expose(), $print);
        self::assertTrue(Totp::decode($key->base32->expose())->matches($key->secret->expose()));
    }

    public function testTotpConfiguration(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $secret = new Secret('example');
        self::assertSame('f', Totp::decode('M Y======')->expose());
        $code = Totp::code($secret, $clock);
        self::assertSame(0, Totp::verify($secret, $code, $clock));
        self::assertNull(Totp::verify($secret, $code, $clock, 1));
        foreach ([
            static fn() => Totp::code($secret, $clock, 0),
            static fn() => Totp::code($secret, $clock, algorithm: 'unsupported'),
            static fn() => Totp::decode('bad*'),
            static fn() => Totp::decode('A'),
            static fn() => Totp::code($secret, $clock, periodSeconds: 0),
            static fn() => Totp::verify($secret, $code, $clock, periodSeconds: 0),
        ] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid TOTP configuration accepted');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
    }

    public static function recoveryCodesRows(): iterable
    {
        foreach (VectorRows::load('recovery-codes', 'cases') as $id => [$row, $group, $suite]) {
            yield $id => [$row, $group, $suite];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('recoveryCodesRows')]
    public function testRecoveryCodes(stdClass $row, string $group, stdClass $suite): void
    {
        self::assertSame($suite->alphabet, RecoveryCode::ALPHABET);
        self::assertMatchesRegularExpression('/' . $suite->format . '/D', RecoveryCode::generate()->expose());

        $code = new Secret($row->input);
        self::assertSame($row->normalized, RecoveryCode::normalize($code)->expose());
        self::assertSame($row->hash, RecoveryCode::hash($code));
        self::assertSame(strlen($row->normalized) !== $suite->normalized_length ? null : 1, RecoveryCode::verify($code, [str_repeat('0', 64), $row->hash]));
    }
}
