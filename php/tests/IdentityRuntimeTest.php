<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\Identity\{AccountLockoutInterface,DefaultRateLimiter,IdentityError,IdentityErrorCode,IdentityService,LockoutFailureResult,LockoutStatus,PasswordCredential,PasswordHashParams,PasswordPolicy,Pbkdf2PasswordHasher};
use Udibo\OAuth2\Identity\MixedPasswordHasher;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService, MemoryIdentityUserStore,MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/Support.php';

final class IdentityRuntimeTest extends TestCase
{
    use Refusals;
    private function accounts(): MemoryIdentityUserStore
    {
        return new MemoryIdentityUserStore(new MemoryIdentitySessionService(new ManualClock(new DateTimeImmutable())));
    }
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
    public function testRefusalsRunTheSameDerivations(): void
    {
        require __DIR__ . '/PasswordWorkTrace.php';
        $store = $this->accounts();
        $pw = new Secret('forest owl');
        $pb = new Pbkdf2PasswordHasher(8);
        $old = $pb->hash($pw);
        $argon = (new \Udibo\OAuth2\Identity\Argon2idPasswordHasher())->hash($pw);
        $plain = $store->import(['login' => 'none'], new Secret('unused'));
        $store->clearLegacyCredential($plain->id());
        $store->create(['login' => 'native'], $old);
        $store->create(['login' => 'argon'], $argon);
        $store->create(['login' => 'bad'], new PasswordCredential($argon->hash, $argon->salt, new PasswordHashParams('argon2id', 2)));
        foreach ([false, true] as $writer) {
            $service = new IdentityService($store, new MixedPasswordHasher(writeArgon2id: $writer, iterations: 8), failedSignInFloorMs: 0);
            foreach (['unknown', 'none', 'native', 'argon', 'bad'] as $login) {
                $GLOBALS['passwordWork'] = [];
                self::assertNull($service->signIn($login, new Secret('wrong')));
                self::assertSame([['pb', 8], ['pb', 1], ['argon', 19456, 2, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13], ['argon', 32768, 2, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13], ['argon', 65536, 2, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13]], $GLOBALS['passwordWork']);
            }
        }
        foreach ([new PasswordHashParams('pbkdf2-sha256', 8, 'extra'), new PasswordHashParams('pbkdf2-sha256', 10000001)] as $params) {
            $GLOBALS['passwordWork'] = [];
            self::assertFalse($pb->verify($pw, new PasswordCredential($old->hash, $old->salt, $params)));
            self::assertSame([['pb', 8]], $GLOBALS['passwordWork']);
        }
        $forward = new MixedPasswordHasher(writeArgon2id: true, iterations: 8);
        foreach ([new PasswordCredential($argon->hash, strtoupper($argon->salt) . 'x', $argon->params),
            new PasswordCredential(new Secret('bad'), $argon->salt, $argon->params),
            new PasswordCredential($argon->hash, $argon->salt, new PasswordHashParams('argon2id', 2))] as $bad) {
            self::assertFalse($forward->verify($pw, $bad));
        }
    }

    public function testMigrationDirectionCannotBeTruthyText(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new MixedPasswordHasher(migrateFromArgon2id: 'false');
    }

    public function testStoredSettingsSurviveEncryptionAndParticipateInComparison(): void
    {
        $store = new \Udibo\OAuth2\Store\StoredIdentityCredential(new Secret(random_bytes(32)), new Random\Engine\Secure(), 'sqlite');
        $credential = (new MixedPasswordHasher(writeArgon2id: true))->hash(new Secret('test owl'));
        $restored = $store->native('owl', $store->seal('owl', $credential));
        self::assertNotNull($restored);
        self::assertTrue($credential->matches($restored));
        self::assertFalse($restored->matches(new PasswordCredential($credential->hash, $credential->salt, new PasswordHashParams('argon2id', 2, 'v=19,m=65536,p=1'))));
    }

    public function testArgon2idBoundsAndEmptyPassword(): void
    {
        $argon = new \Udibo\OAuth2\Identity\Argon2idPasswordHasher();
        $this->refusal(fn() => $argon->hash(new Secret('')), InvalidArgumentException::class);
        $this->refusal(fn() => $argon::fromSodium(new Secret('invalid')), InvalidArgumentException::class);
        $this->refusal(fn() => new MixedPasswordHasher(true, true), InvalidArgumentException::class);
        $password = new Secret('test owl');
        $salt = random_bytes(16);
        $digest = new Secret(bin2hex(sodium_crypto_pwhash(32, $password->expose(), $salt, 2, 19456 * 1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13)));
        $stored = new PasswordCredential($digest, bin2hex($salt), new PasswordHashParams('argon2id', 2, 'v=19,m=19456,p=1'));
        self::assertTrue($argon->verify($password, $stored));
        self::assertTrue($argon->needsRehash($stored));
        $forward = new MixedPasswordHasher(writeArgon2id: true, iterations: 8);
        self::assertTrue($forward->verify($password, $stored));
        self::assertTrue($forward->needsRehash($stored));
        self::assertFalse($argon->verify(new Secret(''), $stored));
        self::assertFalse((new MixedPasswordHasher())->verify(new Secret(''), $stored));
        self::assertFalse($argon->verify($password, new PasswordCredential($digest, bin2hex($salt), new PasswordHashParams('argon2id', 2, 'v=19,m=99999999,p=1'))));
    }

    public function testExistingSodiumHashesAreNativeWithoutRehashing(): void
    {
        $password = new Secret('synthetic owl');
        $phc = \Udibo\OAuth2\Crypto\Password::hash($password);
        $stored = \Udibo\OAuth2\Identity\Argon2idPasswordHasher::fromSodium($phc);
        $reader = new MixedPasswordHasher(writeArgon2id: true);
        self::assertTrue($reader->verify($password, $stored));
        self::assertFalse($reader->needsRehash($stored));
    }

    public function testRollingBackWritesDoesNotReverseTheUpgrade(): void
    {
        $store = $this->accounts();
        $reader = new MixedPasswordHasher();
        $old = new IdentityService($store, $reader);
        $password = new Secret('example-owl-123');
        $user = $old->signUp(['login' => 'owl@example.test'], $password);
        $forward = new IdentityService($store, new MixedPasswordHasher(writeArgon2id: true));
        self::assertNotNull($forward->signIn('owl@example.test', $password));
        $argon = $store->getCredential($user->id());
        self::assertSame('argon2id', $argon?->params?->algorithm);
        self::assertNotNull($old->signIn('owl@example.test', $password));
        self::assertTrue($argon->matches($store->getCredential($user->id())));
        $reverse = new IdentityService($store, new MixedPasswordHasher(migrateFromArgon2id: true));
        self::assertNull($reverse->signIn('owl@example.test', new Secret('wrong')));
        self::assertTrue($argon->matches($store->getCredential($user->id())));
        self::assertNotNull($reverse->signIn('owl@example.test', $password));
        self::assertSame('pbkdf2-sha256', $store->getCredential($user->id())?->params?->algorithm);
    }

    public function testRealSleepAndMonotonicTimer(): void
    {
        $service = new IdentityService($this->accounts(), new Pbkdf2PasswordHasher(1));
        $start = hrtime(true);
        self::assertNull($service->signIn('missing', new Secret('')));
        self::assertGreaterThanOrEqual(250000000, hrtime(true) - $start);
        $limiter = new DefaultRateLimiter(new MemoryRateLimitStore());
        self::assertGreaterThan(intdiv($start, 1000000), $limiter->check('test')->resetAtMs);
    }
    public function testConfigurationFailures(): void
    {
        foreach ([fn() => new DefaultRateLimiter(new MemoryRateLimitStore(), limit: 0),fn() => new Pbkdf2PasswordHasher(0),fn() => new PasswordPolicy(-1),fn() => new IdentityService($this->accounts(), failedSignInFloorMs: -1),fn() => (new Pbkdf2PasswordHasher())->hash(new Secret(''))] as $invalid) {
            self::assertNotSame('', $this->refusal($invalid, InvalidArgumentException::class)->getMessage());
        }
        $foreign = new PasswordCredential(new Secret('hash'), 'salt', new PasswordHashParams('other', 10));
        self::assertFalse((new Pbkdf2PasswordHasher())->verify(new Secret('test'), $foreign));
    }
    public function testLowerCostPasswordVerificationUsesTheCurrentWorkBudget(): void
    {
        $remainingIterations = new ReflectionMethod(Pbkdf2PasswordHasher::class, 'remainingIterations');
        $hasher = new Pbkdf2PasswordHasher(10);
        self::assertSame(9, $remainingIterations->invoke($hasher, 2));
        self::assertSame(1, $remainingIterations->invoke($hasher, 10));
        self::assertSame(0, $remainingIterations->invoke($hasher, 12));
    }
    public function testValidatorCallbacks(): void
    {
        $policy = new PasswordPolicy(validators: [static fn() => 'rejected']);
        self::assertCount(2, $policy->check(new Secret('short'))->issues);
        self::assertFalse($policy->check(new Secret("\xff"))->ok);
        foreach ([new RuntimeException(),new IdentityError(IdentityErrorCode::CaptchaFailed)] as $failure) {
            $policy = new PasswordPolicy(validators: [static fn() => throw $failure]);
            try {
                $policy->assertValid(new Secret('long enough'));
                self::fail('Validator error ignored');
            } catch (IdentityError $error) {
                self::assertSame($failure, $failure instanceof IdentityError ? $error : $error->getPrevious());
            }
        }
    }
    public function testThrowingPsrLoggerAndEventCallback(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('error')->willThrowException(new RuntimeException());
        $accounts = $this->accounts();
        $service = new IdentityService($accounts, new Pbkdf2PasswordHasher(1), onEvent: static fn() => throw new RuntimeException(), logger: $logger);
        $user = $service->signUp(['login' => 'alice'], new Secret('long enough'));
        self::assertSame($user->id(), $accounts->findByIdentifier('alice')?->id());
    }
    public function testLockChangesDuringLookup(): void
    {
        $lock = $this->createMock(AccountLockoutInterface::class);
        $lock->method('status')->willReturn(new LockoutStatus(0, null));
        $lock->method('reserveAttempt')->willReturn(new LockoutFailureResult(3, false, new DateTimeImmutable('+1 hour')));
        $lock->expects(self::once())->method('releaseAttempt')->willReturn(true);
        $service = new IdentityService($this->accounts(), new Pbkdf2PasswordHasher(1), lockout: $lock, failedSignInFloorMs: 0);
        $password = new Secret('long enough');
        $service->signUp(['login' => 'alice'], $password);
        self::assertNull($service->signIn('alice', $password));
    }
    public function testRehashRacingPasswordChange(): void
    {
        foreach (['normal','outage','changed'] as $mode) {
            $accounts = new class (new MemoryIdentitySessionService(new ManualClock(new DateTimeImmutable()))) extends MemoryIdentityUserStore {
                public string $mode;
                public function replaceCredential(string $userId, #[SensitiveParameter] ?PasswordCredential $expected, #[SensitiveParameter] PasswordCredential $credential, #[SensitiveParameter] ?Secret $legacyCredential = null): bool
                {
                    if ($this->mode === 'outage') {
                        throw new RuntimeException();
                    }
                    if ($this->mode === 'changed') {
                        $this->setCredential($userId, (new Pbkdf2PasswordHasher(2))->hash(new Secret('replacement')));
                    }
                    return parent::replaceCredential($userId, $expected, $credential, $legacyCredential);
                }
            };
            $accounts->mode = $mode;
            $password = new Secret('long enough');
            $user = $accounts->create(['login' => 'alice'], (new Pbkdf2PasswordHasher(1))->hash($password));
            $service = new IdentityService($accounts, new Pbkdf2PasswordHasher(2), failedSignInFloorMs: 0);
            self::assertSame($mode === 'changed' ? null : $user->id(), $service->signIn('alice', $password)?->id());
        }
    }
}
