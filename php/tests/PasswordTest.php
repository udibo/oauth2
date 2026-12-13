<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{BcryptVerifier,NativePasswordVerifier};
use Udibo\OAuth2\Identity\{Argon2Verifier,ScryptVerifier};
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Crypto\{Password, RecoveryCode, Totp};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

final class PasswordTest extends TestCase
{
    private function vectors(string $name): stdClass
    {
        return json_decode(file_get_contents("../conformance/vectors/$name.json"), flags: JSON_THROW_ON_ERROR);
    }

    public function testPbkdf2(): void
    {
        foreach ($this->vectors('pbkdf2')->cases as $row) {
            self::assertSame($row->hash, Password::pbkdf2(new Secret($row->password), $row->salt, $row->iterations)->expose());
        }
        $this->expectException(InvalidArgumentException::class);
        Password::pbkdf2(new Secret('test'), 'salt', 0);
    }

    public function testPhc(): void
    {
        foreach ($this->vectors('phc')->cases as $row) {
            $result = Password::parsePhc(new Secret($row->input));
            if ($result === null) {
                self::assertNull($row->result);
            } else {
                $result['params'] = (object) $result['params'];
                self::assertEquals($row->result, (object) $result);
            }
        }
    }

    public function testLegacyFormats(): void
    {
        $suite = $this->vectors('legacy-password-hashes');
        $verifiers = ['bcrypt' => new BcryptVerifier(),'argon2' => new Argon2Verifier(),'scrypt' => new ScryptVerifier()];
        foreach ($verifiers as $kind => $verifier) {
            self::assertSame($kind, $verifier->id());
            foreach ($suite->$kind as $row) {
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

    public function testTotp(): void
    {
        foreach ($this->vectors('totp')->cases as $row) {
            $secret = isset($row->secret_hex) ? new Secret(hex2bin($row->secret_hex)) : Totp::decode($row->secret_base32);
            $clock = new ManualClock(new DateTimeImmutable('@' . $row->time));
            self::assertSame($row->code, Totp::code($secret, $clock, $row->digits, $row->period_seconds, $row->algorithm)->expose());
        }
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

    public function testRecoveryCodes(): void
    {
        $suite = $this->vectors('recovery-codes');
        self::assertSame($suite->alphabet, RecoveryCode::ALPHABET);
        self::assertMatchesRegularExpression('/' . $suite->format . '/D', RecoveryCode::generate()->expose());
        foreach ($suite->cases as $row) {
            $code = new Secret($row->input);
            self::assertSame($row->normalized, RecoveryCode::normalize($code)->expose());
            self::assertSame($row->hash, RecoveryCode::hash($code));
            self::assertSame(strlen($row->normalized) !== $suite->normalized_length ? null : 1, RecoveryCode::verify($code, [str_repeat('0', 64), $row->hash]));
        }
    }
}
