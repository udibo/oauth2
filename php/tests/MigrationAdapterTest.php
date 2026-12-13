<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{DefaultAccountLockout, IdentityService, LegacyPassword,LegacyPasswordVerifierInterface, PasswordNotCheckedException,Pbkdf2PasswordHasher,Pbkdf2Verifier};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService,MemoryIdentityUserStore,MemoryLockoutStore};
use Udibo\OAuth2\Testing\ManualClock;

final class MigrationAdapterTest extends TestCase
{
    public function testPhpEncodingsOfSharedDerivations(): void
    {
        $verifier = new Pbkdf2Verifier();
        $cases = json_decode(file_get_contents('../conformance/vectors/pbkdf2.json'), flags: JSON_THROW_ON_ERROR)->cases;
        foreach ($cases as $row) {
            if ($row->password === '' || $row->salt === '') {
                continue;
            }
            $salt = rtrim(base64_encode($row->salt), '=');
            $hash = rtrim(base64_encode(hex2bin($row->hash)), '=');
            $prefix = '$pbkdf2-sha256$';
            foreach ([$prefix . 'i=' . $row->iterations . '$' . $salt . '$' . $hash,$prefix . $row->iterations . '$' . str_replace('+', '.', $salt . '$' . $hash)] as $encoded) {
                $stored = new Secret($encoded);
                self::assertTrue(LegacyPassword::verify([$verifier], new Secret($row->password), $stored));
            }
        }
    }
    public function testPrivateParserRejectsInvalidDerivationSettings(): void
    {
        $verifier = new Pbkdf2Verifier();
        $salt = base64_encode('salt');
        $hash = rtrim(base64_encode(str_repeat('a', 32)), '=');
        foreach ([str_repeat('x', 8193),'$pbkdf2-foo$i=1$' . $salt,'$pbkdf2-md5$i=1$YWJj$' . $hash,'pbkdf2_sha1$0$s$' . $hash,'pbkdf2_sha1$1500000$s$' . $hash,'pbkdf2_sha1$1$s$bad'] as $invalid) {
            $record = new Secret($invalid);
            self::assertFalse($verifier->canVerify($record));
            self::assertFalse($verifier->verify(new Secret('test'), $record));
        }
        foreach (['0x10','0o20','0b10000'] as $rounds) {
            self::assertTrue($verifier->canVerify(new Secret('pbkdf2_sha1$' . $rounds . '$s$' . $hash)));
        }
        $this->expectException(InvalidArgumentException::class);
        new Pbkdf2Verifier('');
    }
    public function testVerifierExceptionsAndConcurrentReset(): void
    {
        foreach (['different','outage','unavailable'] as $mode) {
            $clock = new ManualClock(new DateTimeImmutable());
            $accounts = new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock));
            $hasher = new Pbkdf2PasswordHasher(1);
            $stored = new Secret('imported');
            $account = $accounts->import(['login' => 'alice'], $stored);
            $lockout = new DefaultAccountLockout(new MemoryLockoutStore($clock), $clock, maxAttempts: 1);
            $broken = $this->createStub(LegacyPasswordVerifierInterface::class);
            $broken->method('canVerify')->willThrowException(new RuntimeException());
            $verifier = $this->createStub(LegacyPasswordVerifierInterface::class);
            $verifier->method('canVerify')->willReturn(true);
            $verifier->method('id')->willReturn('source');
            $verifier->method('verify')->willReturnCallback(static function () use ($mode, $accounts, $account, $hasher) {
                if ($mode === 'unavailable') {
                    throw new PasswordNotCheckedException();
                }
                if ($mode === 'outage') {
                    throw new RuntimeException();
                }
                $accounts->resetCredential($account->id(), $hasher->hash(new Secret('replacement')));
                return true;
            });
            $verifiers = [$broken,$verifier];
            $identity = new IdentityService($accounts, $hasher, lockout: $lockout, failedSignInFloorMs: 0, legacyVerifiers: $verifiers);
            $password = new Secret('original');
            self::assertNull($identity->signIn('alice', $password));
            if ($mode === 'unavailable') {
                self::assertFalse($lockout->status($account->id())->locked);
                try {
                    LegacyPassword::verify($verifiers, $password, $stored);
                    self::fail('Expected verifier outage');
                } catch (PasswordNotCheckedException) {
                    self::assertNull($accounts->getCredential($account->id()));
                }
            } elseif ($mode === 'outage') {
                self::assertFalse(LegacyPassword::verify($verifiers, $password, $stored));
            } else {
                self::assertTrue($hasher->verify(new Secret('replacement'), $accounts->getCredential($account->id())));
            }
        }
    }
}
