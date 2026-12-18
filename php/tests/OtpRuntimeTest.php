<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{IdentityService,IdentityOtpOptions,EmailOtpService,IdentityError,IdentityErrorCode,ProtectionMode,RateLimiterInterface,RateLimitResult,SignInLinkBinding};
use Udibo\OAuth2\Store\{MemoryOtpStore,MemoryIdentityUserStore,MemoryIdentitySessionService,MemoryTokenFlowStore};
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
