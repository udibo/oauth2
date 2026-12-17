<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{AccountLockoutInterface,DeliveryMessage,DeliveryUrl,IdentityService,IdentityTtl,Pbkdf2PasswordHasher,RevocableSessionServiceInterface,TokenFlowService,TokenPurpose,TokenRefusal};
use Udibo\OAuth2\Store\{MemoryTokenFlowStore,MemoryIdentitySessionService,MemoryIdentityUserStore,OtpStoreInterface,TokenFlowStoreInterface};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Secret;

final class MailAdapterTest extends TestCase
{
    public function testInvalidInputsAndRedaction(): void
    {
        $tokens = new TokenFlowService(new MemoryTokenFlowStore(), new ManualClock(new DateTimeImmutable()));
        $secret = new Secret('sensitive');
        self::assertSame('https://app.example/app/verify?code=t', DeliveryUrl::buildTokenUrl('https://app.example/app/', 'verify', new Secret('t'), 'code')->expose());
        $url = DeliveryUrl::buildTokenUrl('https://rp.test/base', '/go?ui.tag=a&key=x&ui.tag=b&key=y#done', $secret, 'key');
        self::assertSame('https://rp.test/go?ui.tag=a&key=sensitive&ui.tag=b#done', $url->expose());
        self::assertSame(Secret::PLACEHOLDER, (string) $url);
        foreach ([fn() => DeliveryUrl::buildTokenUrl('https://rp.test', 'https://outside.test', $secret),fn() => DeliveryUrl::buildTokenUrl('https://rp.test', '//outside.test/', $secret),fn() => new IdentityTtl(0),fn() => $tokens->create('demo', 'u', 0),fn() => DeliveryUrl::forPurpose('https://name@host.test', TokenPurpose::PasswordReset, $secret)] as $invalid) {
            try {
                $invalid();
                self::fail('Expected invalid configuration');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
        foreach (TokenPurpose::cases() as $purpose) {
            $url = DeliveryUrl::forPurpose('https://app.example:8443/old?extra=1', $purpose, $secret);
            self::assertSame(Secret::PLACEHOLDER, (string) $url);
            self::assertStringStartsWith('https://app.example:8443/', $url->expose());
        }
        self::assertSame(TokenRefusal::Invalid, $tokens->inspect('demo', new Secret('')));
    }
    public function testExternalAdaptersAfterCredentialCommit(): void
    {
        foreach (['sessions','lockout','otp'] as $fault) {
            $clock = new ManualClock(new DateTimeImmutable());
            $users = new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock));
            $tokens = new TokenFlowService(new MemoryTokenFlowStore(), $clock);
            $hasher = new Pbkdf2PasswordHasher(1);
            $user = $users->create(['email' => 'Alice@example.com'], $hasher->hash(new Secret('previous')));
            $link = $tokens->create(TokenPurpose::PasswordReset, $user->id(), 1000, (object) ['email' => 'Alice@example.com']);
            $otp = $this->createMock(OtpStoreInterface::class);
            $invalidate = $otp->expects(self::once())->method('invalidate')->with('alice@example.com', 'signin');
            $sessions = $this->createMock(RevocableSessionServiceInterface::class);
            $revoke = $sessions->expects(self::once())->method('revokeAllByUser')->with($user->id());
            $lock = $this->createMock(AccountLockoutInterface::class);
            $reset = $lock->expects($fault === 'sessions' ? self::never() : self::once())->method('reset');
            $failure = new RuntimeException('outage');
            (match ($fault) {
                'otp' => $invalidate,'sessions' => $revoke,'lockout' => $reset,
            })->willThrowException($failure);
            $identity = new IdentityService($users, $hasher, lockout: $lock, tokens: $tokens, mailLimiter: new \Udibo\OAuth2\Identity\DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore()), sessions: $sessions, otpStore: $otp);
            $password = new Secret('replacement');
            try {
                self::assertSame($user->id(), $identity->resetPassword($link->token, $password));
                self::assertSame('otp', $fault);
            } catch (RuntimeException $e) {
                self::assertSame($failure, $e);
                self::assertNotSame('otp', $fault);
            }
            self::assertTrue($hasher->verify($password, $users->getCredential($user->id())));
        }
    }
    public function testFailedDeliveryAndFailedCleanupNeverLogTheToken(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $store = $this->createMock(TokenFlowStoreInterface::class);
        $store->expects(self::once())->method('get')->willThrowException(new RuntimeException());
        $events = [];
        $identity = new IdentityService(new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock)), tokens: new TokenFlowService($store, $clock), mailLimiter: new \Udibo\OAuth2\Identity\DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore()), baseUrl: 'https://app.example', delivery: static function (#[SensitiveParameter] DeliveryMessage $message) {
            throw new RuntimeException($message->token->expose());
        }, onEvent: static function ($event) use (&$events) {
            $events[] = $event;
        });
        $identity->requestEmailVerification('user', 'alice@example.com');
        self::assertFalse($events[0]->invalidated);
        self::assertSame('Delivery failed', $events[0]->error);
    }
}
