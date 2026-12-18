<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Identity\{EmailOtpService,VerifyOtpResult};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Store\{OtpRecord, OtpStoreInterface};

/**
 * @internal Email verification store with multiple overlapping active deliveries.
 * @phpstan-require-extends TestCase
 */
trait EmailCodeCases
{
    /** Fixture isolated from all other test cases. */
    abstract protected function otps(): OtpStoreInterface;

    /**
     * Release eight claimants or counters at the same barrier.
     * @param 'consume'|'attempt' $operation
     * @return list<bool|int>
     */
    abstract protected function raceOtps(string $id, string $operation): array;

    private function delivery(string $id, int $offset = 0, string $email = 'a@example.com', string $purpose = 'login'): OtpRecord
    {
        $created = new \DateTimeImmutable('@' . (1000000000 + $offset));
        $record = new OtpRecord($id, $email, $purpose, new Secret('digest-' . $id), $created->modify('+10 minutes'), 0, 5, $created);
        $this->otps()->create($record);
        return $record;
    }

    private function latestCode(string $email = 'a@example.com', string $purpose = 'login'): ?OtpRecord
    {
        return $this->otps()->findActive($email, $purpose);
    }

    private function separateCodes(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000003', email: 'b@example.com');
        $this->delivery('00000000-0000-4000-8000-000000000004', purpose: 'reset');
    }

    private function unrelatedCodesSurvive(): void
    {
        self::assertSame('00000000-0000-4000-8000-000000000003', $this->latestCode('b@example.com')?->id);
        self::assertSame('00000000-0000-4000-8000-000000000004', $this->latestCode(purpose: 'reset')?->id);
    }
    /** [contract:otp-store/create-findactive/returns-null-pair-has-no] */
    public function testOtpMissing(): void
    {
        self::assertNull($this->latestCode());
    }

    /** [contract:otp-store/create-findactive/round-trips-every-field-created] */
    public function testOtpRecord(): void
    {
        $expected = $this->delivery('00000000-0000-4000-8000-000000000001');
        $actual = $this->latestCode();
        self::assertNotNull($actual);
        self::assertTrue($actual->codeHash->matches($expected->codeHash->expose()));
        self::assertEquals($expected->id, $actual->id);
        self::assertEquals($expected->email, $actual->email);
        self::assertEquals($expected->purpose, $actual->purpose);
        self::assertEquals($expected->attempts, $actual->attempts);
        self::assertEquals($expected->maxAttempts, $actual->maxAttempts);
        self::assertEquals($expected->createdAt, $actual->createdAt);
        self::assertEquals($expected->expiresAt, $actual->expiresAt);
    }

    /** [contract:otp-store/create-findactive/returns-most-recently-created-active] */
    public function testOtpLatest(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        self::assertSame('00000000-0000-4000-8000-000000000002', $this->latestCode()?->id);
    }



    /** [contract:otp-store/create-findactive/returns-expired-record-rather-than] */
    public function testOtpExpired(): void
    {
        $expired = $this->delivery('00000000-0000-4000-8000-000000000001', -1000);
        self::assertEquals($expired->expiresAt, $this->latestCode()?->expiresAt);
    }

    /** [contract:otp-store/create-findactive/scopes-lookups-email-purpose] */
    public function testOtpPairs(): void
    {
        $this->separateCodes();
        self::assertSame('00000000-0000-4000-8000-000000000001', $this->latestCode()?->id);
        $this->unrelatedCodesSurvive();
    }

    /** [contract:otp-store/consume/claims-active-code-exactly-n] */
    public function testOtpConcurrentClaim(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $results = $this->raceOtps('00000000-0000-4000-8000-000000000001', 'consume');
        self::assertCount(8, $results);
        self::assertCount(1, array_keys($results, true, true));
        self::assertNull($this->latestCode());
    }

    /** [contract:otp-store/consume/takes-record-out-active-set] */
    public function testOtpConsumed(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        self::assertTrue($this->otps()->consume('00000000-0000-4000-8000-000000000001'));
        self::assertNull($this->latestCode());
        self::assertFalse($this->otps()->consume('00000000-0000-4000-8000-000000000001'));
    }

    /** [contract:otp-store/consume/retires-every-older-active-code] */
    public function testOtpRetireOlder(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        self::assertTrue($this->otps()->consume('00000000-0000-4000-8000-000000000002'));
        self::assertNull($this->latestCode());
        self::assertFalse($this->otps()->consume('00000000-0000-4000-8000-000000000001'));
    }



    /** [contract:otp-store/consume/retires-nothing-claim-fails] */
    public function testOtpFailedClaim(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1, 'b@example.com');
        $this->otps()->invalidateById('00000000-0000-4000-8000-000000000002');
        self::assertFalse($this->otps()->consume('00000000-0000-4000-8000-000000000002'));
        self::assertSame('00000000-0000-4000-8000-000000000001', $this->latestCode()?->id);
    }

    /** [contract:otp-store/consume/leaves-other-emails-other-purposes] */
    public function testOtpClaimIsolation(): void
    {
        $this->separateCodes();
        self::assertTrue($this->otps()->consume('00000000-0000-4000-8000-000000000001'));
        self::assertNull($this->latestCode());
        $this->unrelatedCodesSurvive();
    }

    /** [contract:otp-store/consume/no-op-unknown-id] */
    public function testOtpUnknownClaim(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        self::assertFalse($this->otps()->consume('00000000-0000-4000-8000-000000000006'));
        self::assertSame('00000000-0000-4000-8000-000000000001', $this->latestCode()?->id);
    }



    /** [contract:otp-store/invalidatebyid/leaves-newer-code-active] */
    public function testOtpInvalidateOlder(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        $this->otps()->invalidateById('00000000-0000-4000-8000-000000000001');
        self::assertSame('00000000-0000-4000-8000-000000000002', $this->latestCode()?->id);
    }

    /** [contract:otp-store/invalidatebyid/no-op-unknown-id] */
    public function testOtpInvalidateUnknown(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->otps()->invalidateById('00000000-0000-4000-8000-000000000005');
        self::assertSame('00000000-0000-4000-8000-000000000001', $this->latestCode()?->id);
    }

    /** [contract:otp-store/invalidate/deactivates-every-active-code-pair] */
    public function testOtpInvalidateAll(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1);
        $this->otps()->invalidate('a@example.com', 'login');
        self::assertNull($this->latestCode());
        self::assertFalse($this->otps()->consume('00000000-0000-4000-8000-000000000001'));
        self::assertFalse($this->otps()->consume('00000000-0000-4000-8000-000000000002'));
    }

    /** [contract:otp-store/invalidate/leaves-other-emails-other-purposes] */
    public function testOtpInvalidatePair(): void
    {
        $this->separateCodes();
        $this->otps()->invalidate('a@example.com', 'login');
        self::assertNull($this->latestCode());
        $this->unrelatedCodesSurvive();
    }

    /** [contract:otp-store/invalidate/no-op-pair-has-no] */
    public function testOtpInvalidateAbsent(): void
    {
        $this->otps()->invalidate('a@example.com', 'login');
        self::assertNull($this->latestCode());
    }

    /** [contract:otp-store/recordattempt/returns-count-after-increment] */
    public function testOtpAttempt(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        self::assertSame(1, $this->otps()->recordAttempt('00000000-0000-4000-8000-000000000001'));
        self::assertSame(2, $this->otps()->recordAttempt('00000000-0000-4000-8000-000000000001'));
        self::assertSame(2, $this->latestCode()?->attempts);
    }

    /** [contract:otp-store/recordattempt/returns-0-unknown-id] */
    public function testOtpUnknownAttempt(): void
    {
        self::assertSame(0, $this->otps()->recordAttempt('00000000-0000-4000-8000-000000000006'));
    }

    /** [contract:otp-store/recordattempt/counts-each-record-separately] */
    public function testOtpSeparateAttempts(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $this->delivery('00000000-0000-4000-8000-000000000002', 1, 'b@example.com');
        self::assertSame(1, $this->otps()->recordAttempt('00000000-0000-4000-8000-000000000001'));
        self::assertSame(2, $this->otps()->recordAttempt('00000000-0000-4000-8000-000000000001'));
        self::assertSame(1, $this->otps()->recordAttempt('00000000-0000-4000-8000-000000000002'));
    }

    /** [contract:otp-store/recordattempt/gives-every-concurrent-guess-own] */
    public function testOtpConcurrentAttempts(): void
    {
        $this->delivery('00000000-0000-4000-8000-000000000001');
        $counts = $this->raceOtps('00000000-0000-4000-8000-000000000001', 'attempt');
        sort($counts);
        self::assertSame(range(1, 8), $counts);
        self::assertSame(8, $this->latestCode()?->attempts);
    }

    /** [contract:otp-store/emailotpservice-over-store/leaves-no-older-code-redeemable] */
    public function testOtpServiceRetiresOverlappingDeliveries(): void
    {
        [$service,$codes,$active] = $this->overlappingDeliveries();
        self::assertSame(VerifyOtpResult::Success, $service->verify('a@example.com', 'login', $codes[$active->id]));
        unset($codes[$active->id]);
        self::assertNull($this->latestCode());
        foreach ($codes as $older) {
            self::assertSame(VerifyOtpResult::Invalid, $service->verify('a@example.com', 'login', $older));
        }
    }

    /** @return array{EmailOtpService,array<string,Secret>,OtpRecord} */
    private function overlappingDeliveries(): array
    {
        $store = $this->otps();
        $clock = new ManualClock(new \DateTimeImmutable('@1000000000'));
        // Both sends finish invalidation before either writes. Hold the first at create.
        $gate = new class ($store) implements OtpStoreInterface {
            public function __construct(private OtpStoreInterface $store) {}
            public function create(#[\SensitiveParameter] OtpRecord $record): void
            {
                if (\Fiber::getCurrent() !== null) {
                    \Fiber::suspend();
                }
                $this->store->create($record);
            }
            public function invalidate(string $email, string $purpose): void
            {
                $this->store->invalidate($email, $purpose);
            }
            public function findActive(string $email, string $purpose): ?OtpRecord
            {
                return $this->store->findActive($email, $purpose);
            }
            public function consume(string $id, ?string $subject = null): bool
            {
                return $this->store->consume($id, $subject);
            }
            public function recordAttempt(string $id): int
            {
                return $this->store->recordAttempt($id);
            }
            public function invalidateById(string $id): void
            {
                $this->store->invalidateById($id);
            }
        };
        $service = new EmailOtpService($gate, $clock);
        $codes = [];
        $receive = static function (#[\SensitiveParameter] Secret $code, \DateTimeImmutable $_, string $id) use (&$codes): void {
            $codes[$id] = $code;
        };
        $request = static fn() => $service->request('a@example.com', 'login', $receive);
        $first = new \Fiber($request);
        $second = new \Fiber($request);
        $first->start();
        $clock->advance(1);
        $second->start();
        $first->resume();
        $second->resume();
        $active = $this->latestCode();
        self::assertNotNull($active);
        self::assertCount(2, $codes);
        return [$service,$codes,$active];
    }
}
