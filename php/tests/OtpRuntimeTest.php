<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{IdentityService,IdentityOtpOptions,EmailOtpService,IdentityError,IdentityErrorCode,ProtectionMode,RateLimiterInterface,RateLimitResult,SignInLinkBinding,VerifyOtpResult};
use Udibo\OAuth2\Store\{MemoryOtpStore,MemoryIdentityUserStore,MemoryIdentitySessionService,MemoryTokenFlowStore,OtpRecord,OtpStoreInterface};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Secret;

final class OtpRuntimeTest extends TestCase
{
    public function testInjectedLimiterFailures(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        foreach ([ProtectionMode::Enforce,ProtectionMode::LogOnly] as $mode) {
            foreach ([new RuntimeException(),new IdentityError(IdentityErrorCode::InvalidToken),null] as $failure) {
                $limiter = $this->createMock(RateLimiterInterface::class);
                $method = $limiter->expects(self::once())->method('check');
                if ($failure !== null) {
                    $method->willThrowException($failure);
                } else {
                    $method->willReturn(new RateLimitResult(false, 0, 1000, 100));
                }
                $codes = new EmailOtpService(new MemoryOtpStore(), $clock, rateLimiter: $limiter, protectionMode: $mode);
                $sent = false;
                try {
                    $codes->request('a@example.org', 'signin', static function () use (&$sent) {
                        $sent = true;
                    });
                    self::assertSame(ProtectionMode::LogOnly, $mode);
                    self::assertNotInstanceOf(IdentityError::class, $failure);
                    self::assertTrue($sent);
                } catch (IdentityError $error) {
                    self::assertSame($failure instanceof IdentityError ? IdentityErrorCode::InvalidToken : IdentityErrorCode::RateLimited, $error->error);
                    self::assertFalse($sent);
                }
            }
        }
    }
    public function testConfigurationBeforeDelivery(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        foreach ([0,65] as $digits) {
            try {
                new EmailOtpService(new MemoryOtpStore(), $clock, digits: $digits);
                self::fail('Invalid digits');
            } catch (InvalidArgumentException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
        $codes = new EmailOtpService(new MemoryOtpStore(), $clock, ttlMs: PHP_INT_MAX);
        $this->expectException(InvalidArgumentException::class);
        $codes->request('a@example.org', 'signin', static function () {
            self::fail('Unexpected delivery');
        });
    }
    public function testMissingAndLiveRecordsEachReserveOneStoreAttempt(): void
    {
        $store = new class implements OtpStoreInterface {
            private MemoryOtpStore $inner;
            /** @var list<string> */
            public array $attempted = [];
            public function __construct()
            {
                $this->inner = new MemoryOtpStore();
            }
            public function create(#[SensitiveParameter] OtpRecord $record): void
            {
                $this->inner->create($record);
            }
            public function findActive(string $email, string $purpose): ?OtpRecord
            {
                return $this->inner->findActive($email, $purpose);
            }
            public function recordAttempt(string $id): int
            {
                $this->attempted[] = $id;
                return $this->inner->recordAttempt($id);
            }
            public function consume(string $id): bool
            {
                return $this->inner->consume($id);
            }
            public function invalidateById(string $id): void
            {
                $this->inner->invalidateById($id);
            }
            public function invalidate(string $email, string $purpose): void
            {
                $this->inner->invalidate($email, $purpose);
            }
        };
        $clock = new ManualClock(new DateTimeImmutable());
        $codes = new EmailOtpService($store, $clock);
        $code = null;
        $requested = $codes->request('a@example.org', 'signin', static function (#[SensitiveParameter] Secret $delivered) use (&$code): void {
            $code = $delivered;
        });

        self::assertSame(VerifyOtpResult::Invalid, $codes->verify('ghost@example.org', 'signin', new Secret('123456')));
        self::assertCount(1, $store->attempted);
        self::assertNotSame($requested->id, $store->attempted[0]);
        self::assertSame(0, $store->findActive('a@example.org', 'signin')?->attempts);

        self::assertInstanceOf(Secret::class, $code);
        $wrong = new Secret($code->expose() === '000000' ? '111111' : '000000');
        self::assertSame(VerifyOtpResult::Invalid, $codes->verify('a@example.org', 'signin', $wrong));
        self::assertCount(2, $store->attempted);
        self::assertSame($requested->id, $store->attempted[1]);
        self::assertSame(1, $store->findActive('a@example.org', 'signin')?->attempts);
        self::assertSame(VerifyOtpResult::Success, $codes->verify('a@example.org', 'signin', $code));
    }
    public function testNonceDoesNotLeakThroughJson(): void
    {
        $proof = SignInLinkBinding::create(new Secret('invalid'));
        $retained = SignInLinkBinding::create($proof->nonce);
        self::assertTrue(SignInLinkBinding::verify($retained->nonce, $proof->binding));
        self::assertStringNotContainsString($proof->nonce->expose(), json_encode($proof, JSON_THROW_ON_ERROR));
    }
    public function testCodeOptionsAndResetStoreCannotDisagree(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $store = new MemoryOtpStore();
        $options = new IdentityOtpOptions($store, $clock, digits: 8, ttlMs: 500);
        $receipt = $options->codes->request('alice@example.org', 'demo', static function (#[SensitiveParameter] Secret $code) {
            self::assertSame(8, strlen($code->expose()));
        });
        self::assertSame($clock->now()->modify('+500 milliseconds')->format('Uv'), $receipt->expiresAt->format('Uv'));
        $this->expectException(InvalidArgumentException::class);
        new IdentityService(new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock)), mailLimiter: new \Udibo\OAuth2\Identity\DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore()), otpStore: $store, otp: $options);
    }
    public function testAccountCodeKeepsItsIssuanceSubject(): void
    {
        $codes = new EmailOtpService(new MemoryOtpStore(), new ManualClock(new DateTimeImmutable()));
        /** @var ?Secret $delivered */
        $delivered = null;
        $codes->request('alice@example.org', 'signin', static function (#[SensitiveParameter] Secret $code) use (&$delivered): void {
            $delivered = $code;
        }, 'account-a');
        self::assertInstanceOf(Secret::class, $delivered);
        self::assertSame(\Udibo\OAuth2\Identity\VerifyOtpResult::Invalid, $codes->verify('alice@example.org', 'signin', $delivered, 'account-b'));
        self::assertSame(\Udibo\OAuth2\Identity\VerifyOtpResult::Success, $codes->verify('alice@example.org', 'signin', $delivered, 'account-a'));
    }
    public function testCustomLinkLifetimeIsCheckedBeforeDelivery(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $identity = new IdentityService(new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock)), tokens: new \Udibo\OAuth2\Identity\TokenFlowService(new MemoryTokenFlowStore(), $clock), mailLimiter: new \Udibo\OAuth2\Identity\DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore()));
        $this->expectException(InvalidArgumentException::class);
        $identity->requestSignInLink('alice@example.org', ttlMs: 0);
    }
    public function testMailFlowsRefuseAProcessLocalDefaultLimiter(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $this->expectException(InvalidArgumentException::class);
        new IdentityService(new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock)), tokens: new \Udibo\OAuth2\Identity\TokenFlowService(new MemoryTokenFlowStore(), $clock));
    }
}
