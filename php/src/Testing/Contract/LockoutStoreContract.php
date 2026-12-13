<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\{Database, LockoutRecord, LockoutStoreInterface};

/**
 * Atomic reservations, conditional locks and compensating releases.
 * @phpstan-require-extends TestCase
 */
trait LockoutStoreContract
{
    /** Empty at the start of each test. Use fresh connections for durable stores. */
    abstract protected function lockouts(): LockoutStoreInterface;

    /**
     * Release eight workers together at the specified time for account A.
     * Lock worker i proposes failures=1 and end=now+1000+i milliseconds.
     * Mixed workers alternate increment and release. Release threshold is 3.
     * @param 'increment'|'lock'|'release'|'mixed' $action
     * @return list<int|null> Counts, lock ends in milliseconds or null for releases.
     */
    abstract protected function raceLockouts(string $action, \DateTimeImmutable $now): array;

    private function attemptTime(int $offset = 0): \DateTimeImmutable
    {
        return Database::instant(1000000000000 + $offset);
    }

    private function attemptCount(string $account = 'A'): ?int
    {
        return $this->lockouts()->get($account, $this->attemptTime())?->failures;
    }

    private function checkSnapshot(int $count, ?int $offset = null): void
    {
        $current = $this->lockouts()->get('A', $this->attemptTime());
        self::assertNotNull($current);
        self::assertSame($count, $current->failures);
        self::assertEquals($offset === null ? null : $this->attemptTime($offset), $current->lockedUntil);
    }
    /** [contract:lockout-store/get/returns-undefined-account-no-record] */
    public function testLockoutUnknown(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        self::assertNull($s->get('A', $now));
    }

    /** [contract:lockout-store/increment/records-first-failure] */
    public function testLockoutFirst(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        self::assertSame(1, $s->increment('A', $now)->failures);
        $this->checkSnapshot(1);
    }

    /** [contract:lockout-store/increment/adds-failure-per-call] */
    public function testLockoutIncrement(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('A', $now);
        self::assertSame(2, $s->increment('A', $now)->failures);
        $this->checkSnapshot(2);
    }

    /** [contract:lockout-store/increment/counts-each-account-own] */
    public function testLockoutIndependent(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('A', $now);
        $s->increment('A', $now);
        $s->increment('B', $now);
        $this->checkSnapshot(2);
        self::assertSame(1, $this->attemptCount('B'));
    }

    /** [contract:lockout-store/increment/keeps-active-lock-counting-failure] */
    public function testLockoutActive(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        self::assertEquals($this->attemptTime(800), $s->increment('A', $now)->lockedUntil);
        $this->checkSnapshot(4, 800);
    }

    /** [contract:lockout-store/increment/starts-fresh-count-once-lock] */
    public function testLockoutExpired(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(-1)));
        self::assertSame(1, $s->increment('A', $now)->failures);
        $this->checkSnapshot(1);
    }

    /** [contract:lockout-store/increment/gives-every-concurrent-failure-own] */
    public function testLockoutConcurrentIncrements(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $counts = $this->raceLockouts('increment', $now);
        sort($counts);
        self::assertSame(range(1, 8), $counts);
        $this->checkSnapshot(8);
    }

    /** [contract:lockout-store/increment/gives-every-concurrent-attempt-against] */
    public function testLockoutConcurrentIncrementsLocked(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        $counts = $this->raceLockouts('increment', $now);
        sort($counts);
        self::assertSame(range(4, 11), $counts);
        $this->checkSnapshot(11, 800);
    }

    /** [contract:lockout-store/set/persists-record-given] */
    public function testLockoutSet(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        $this->checkSnapshot(3, 800);
    }

    /** [contract:lockout-store/set/replaces-record-was-already-there] */
    public function testLockoutReplace(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        $s->set('A', new LockoutRecord(9));
        $this->checkSnapshot(9);
    }

    /** [contract:lockout-store/lock/locks-account-count-stands-keeping] */
    public function testLockoutLock(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3));
        self::assertEquals($this->attemptTime(500), $s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now));
        $this->checkSnapshot(3, 500);
    }

    /** [contract:lockout-store/lock/locks-later-attempts-counted-past] */
    public function testLockoutLater(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3));
        $s->increment('A', $now);
        self::assertEquals($this->attemptTime(500), $s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now));
        $this->checkSnapshot(4, 500);
    }

    /** [contract:lockout-store/lock/leaves-active-locks-end-alone] */
    public function testLockoutActiveDeadline(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        self::assertEquals($this->attemptTime(800), $s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now));
        $this->checkSnapshot(3, 800);
    }

    /** [contract:lockout-store/lock/gives-concurrent-locks-end] */
    public function testLockoutConcurrentLocks(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('A', $now);
        $ends = $this->raceLockouts('lock', $now);
        self::assertCount(8, $ends);
        self::assertCount(1, array_unique($ends));
        self::assertNotNull($ends[0]);
        self::assertContains($ends[0], range(1000000001000, 1000000001007));
        self::assertEquals(Database::instant($ends[0]), $s->get('A', $now)?->lockedUntil);
    }

    /** [contract:lockout-store/lock/replaces-lock-has-expired] */
    public function testLockoutRelock(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(-1)));
        self::assertEquals($this->attemptTime(500), $s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now));
        $this->checkSnapshot(3, 500);
    }

    /** [contract:lockout-store/lock/refuses-once-account-was-cleared] */
    public function testLockoutLostLock(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3));
        $s->clear('A');
        self::assertNull($s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now));
        self::assertNull($s->get('A', $now));
    }

    /** [contract:lockout-store/lock/refuses-once-fresh-count-started] */
    public function testLockoutNewWindow(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3));
        $s->clear('A');
        $s->increment('A', $now);
        self::assertNull($s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now));
        $this->checkSnapshot(1);
    }

    /** [contract:lockout-store/lock/locks-only-account-given] */
    public function testLockoutOneAccount(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('B', $now);
        $s->set('A', new LockoutRecord(3));
        $s->lock('A', new LockoutRecord(3, $this->attemptTime(500)), $now);
        $this->checkSnapshot(3, 500);
        self::assertNull($s->get('B', $now)?->lockedUntil);
        self::assertSame(1, $this->attemptCount('B'));
    }

    /** [contract:lockout-store/release/takes-back-counted-attempt] */
    public function testLockoutUndo(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3));
        $s->release('A', 3, $now);
        $this->checkSnapshot(2);
    }

    /** [contract:lockout-store/release/leaves-no-count-behind-last] */
    public function testLockoutLast(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('A', $now);
        $s->release('A', 3, $now);
        self::assertNull($s->get('A', $now));
    }

    /** [contract:lockout-store/release/never-takes-count-below-zero] */
    public function testLockoutNoUnderflow(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->release('A', 3, $now);
        $s->release('A', 3, $now);
        self::assertNull($s->get('A', $now));
        self::assertSame(1, $s->increment('A', $now)->failures);
    }

    /** [contract:lockout-store/release/drops-lock-once-count-falls] */
    public function testLockoutUndoLock(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        $s->release('A', 3, $now);
        $this->checkSnapshot(2);
    }

    /** [contract:lockout-store/release/keeps-lock-count-still-reaches] */
    public function testLockoutKeepLock(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(4, $this->attemptTime(800)));
        $s->release('A', 3, $now);
        $this->checkSnapshot(3, 800);
    }

    /** [contract:lockout-store/release/takes-back-exactly-attempt-per] */
    public function testLockoutMixed(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(10));
        self::assertCount(8, $this->raceLockouts('mixed', $now));
        $this->checkSnapshot(10);
    }

    /** [contract:lockout-store/release/takes-back-attempt-per-concurrent] */
    public function testLockoutConcurrentReleases(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(10));
        self::assertCount(8, $this->raceLockouts('release', $now));
        $this->checkSnapshot(2);
    }

    /** [contract:lockout-store/release/leaves-record-whose-lock-has] */
    public function testLockoutUndoExpired(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(-1)));
        $s->release('A', 3, $now);
        $this->checkSnapshot(3, -1);
    }

    /** [contract:lockout-store/release/releases-only-account-given] */
    public function testLockoutReleaseOne(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('B', $now);
        $s->set('A', new LockoutRecord(3));
        $s->release('A', 3, $now);
        $this->checkSnapshot(2);
        self::assertSame(1, $this->attemptCount('B'));
    }

    /** [contract:lockout-store/clear/drops-accounts-failures-lock] */
    public function testLockoutReset(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        $s->clear('A');
        self::assertNull($s->get('A', $now));
    }

    /** [contract:lockout-store/clear/clears-only-account-given] */
    public function testLockoutResetOne(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->increment('B', $now);
        $s->set('A', new LockoutRecord(3, $this->attemptTime(800)));
        $s->clear('A');
        self::assertNull($s->get('A', $now));
        self::assertSame(1, $this->attemptCount('B'));
    }

    /** [contract:lockout-store/clear/no-op-account-no-record] */
    public function testLockoutClearUnknown(): void
    {
        $s = $this->lockouts();
        $now = $this->attemptTime();
        $s->clear('A');
        self::assertNull($s->get('A', $now));
    }

}
