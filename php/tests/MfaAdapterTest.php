<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\Crypto\Totp;
use Udibo\OAuth2\Identity\{IdentityError,IdentityErrorCode,MfaService,MfaTotpOptions,RateLimiterInterface,RateLimitResult};
use Udibo\OAuth2\Store\{MemoryMfaStore,MfaStoreInterface,MfaTotpRecord};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Secret;

final class MfaAdapterTest extends TestCase
{
    public function testInvalidSettingsAndProvisioning(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $key = Totp::generate();
        self::assertSame(20, strlen($key->secret->expose()));
        self::assertTrue($key->secret->matches(Totp::decode("\u{feff}=" . $key->base32->expose())->expose()));
        foreach ([fn() => new MfaTotpOptions(windows: -1),fn() => Totp::verify($key->secret, new Secret('0'), $clock, windows: -1),fn() => Totp::provisioningUri(new Secret('bad*'), 'service', 'name'),fn() => new MfaService(new MemoryMfaStore(), $clock, new \Udibo\OAuth2\Identity\DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore()), recoveryCodeCount: 0)] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid MFA configuration accepted');
            } catch (InvalidArgumentException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }
    public function testFailedRecoveryHashWriteRollsBackEnrollment(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $seed = Totp::generate();
        $store = $this->createMock(MfaStoreInterface::class);
        $store->method('getTotp')->willReturn(new MfaTotpRecord(pendingSecretBase32: $seed->base32));
        $store->expects(self::once())->method('activateTotp')->willReturn(true);
        $store->expects(self::once())->method('setRecoveryHashes')->willThrowException(new RuntimeException('unavailable'));
        $store->expects(self::once())->method('clearTotp')->with('alice');
        $this->expectExceptionMessage('unavailable');
        (new MfaService($store, $clock, new \Udibo\OAuth2\Identity\DefaultRateLimiter(new \Udibo\OAuth2\Store\MemoryRateLimitStore())))->confirmEnrollment('alice', Totp::code($seed->secret, $clock));
    }
    public function testFailuresAfterCommitCannotReverseEnrollment(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter->method('check')->willReturn(new RateLimitResult(true, 1, 1000, 0));
        $limiter->expects(self::once())->method('reset')->willThrowException(new RuntimeException());
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::exactly(2))->method('error')->willThrowException(new RuntimeException());
        $mfa = new MfaService(new MemoryMfaStore(), $clock, rateLimiter: $limiter, onEvent: static fn() => throw new RuntimeException(), logger: $logger);
        $start = $mfa->startEnrollment('u', 'Example', 'name');
        self::assertNotNull($mfa->confirmEnrollment('u', Totp::code(Totp::decode($start->base32->expose()), $clock)));
        self::assertTrue($mfa->isEnrolled('u'));
    }
    public function testIdentityFailureFromLimiterPassesThrough(): void
    {
        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter->expects(self::once())->method('check')->willThrowException(new IdentityError(IdentityErrorCode::InvalidToken));
        $mfa = new MfaService(new MemoryMfaStore(), new ManualClock(new DateTimeImmutable()), rateLimiter: $limiter);
        $this->expectException(IdentityError::class);
        $mfa->verify('alice', new Secret('123456'));
    }
}
