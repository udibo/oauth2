<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use Udibo\OAuth2\Store\RateLimitStoreInterface;
use Udibo\OAuth2\Store\RateLimitWindow;
use PHPUnit\Framework\TestCase;

/**
 * Add to a PHPUnit test case with a fresh store per test.
 * @phpstan-require-extends TestCase
 */
trait RateLimitStoreContract
{
    /** Return a handle to this test's store. */
    abstract protected function rateStore(): RateLimitStoreInterface;

    /**
     * Start independent workers at a barrier and return each increment's count.
     * @return list<int>
     */
    abstract protected function raceIncrements(string $key, int $windowMs, int $nowMs, int $workers): array;

    /** [contract:rate-limit-store/increment/opens-window-count-1-ends] */
    public function testFirstWindow(): void
    {
        self::assertEquals(new RateLimitWindow(1, 60100), $this->rateStore()->increment('a', 60000, 100));
    }

    /** [contract:rate-limit-store/increment/counts-up-within-window-without] */
    public function testFixedWindow(): void
    {
        foreach ([100, 110, 120] as $index => $now) {
            self::assertEquals(new RateLimitWindow($index + 1, 60100), $this->rateStore()->increment('a', 60000, $now));
        }
    }

    /** [contract:rate-limit-store/increment/opens-fresh-window-once-previous] */
    public function testLapsedWindow(): void
    {
        $end = $this->rateStore()->increment('a', 60000, 100)->resetAtMs;
        self::assertEquals(new RateLimitWindow(1, $end + 60001), $this->rateStore()->increment('a', 60000, $end + 1));
    }

    /** [contract:rate-limit-store/increment/counts-each-key-own] */
    public function testCountersIndependent(): void
    {
        $this->rateStore()->increment('a', 60000, 100);
        $this->rateStore()->increment('a', 60000, 100);
        self::assertSame(1, $this->rateStore()->increment('b', 60000, 100)->count);
    }

    /** [contract:rate-limit-store/increment/gives-every-concurrent-hit-own] */
    public function testRaceCounter(): void
    {
        $counts = $this->raceIncrements('a', 60000, 100, 5);
        sort($counts);
        self::assertSame([1, 2, 3, 4, 5], $counts);
        self::assertSame(6, $this->rateStore()->increment('a', 60000, 100)->count);
    }

    /** [contract:rate-limit-store/reset/sends-key-back-fresh-window] */
    public function testResetWindow(): void
    {
        $this->rateStore()->increment('a', 60000, 100);
        $this->rateStore()->increment('a', 60000, 110);
        $this->rateStore()->reset('a');
        self::assertEquals(new RateLimitWindow(1, 60120), $this->rateStore()->increment('a', 60000, 120));
    }

    /** [contract:rate-limit-store/reset/clears-only-key-given] */
    public function testResetIsolation(): void
    {
        $this->rateStore()->increment('a', 60000, 100);
        $this->rateStore()->increment('b', 60000, 100);
        $this->rateStore()->reset('a');
        self::assertSame(2, $this->rateStore()->increment('b', 60000, 100)->count);
    }

    /** [contract:rate-limit-store/reset/no-op-key-no-counter] */
    public function testResetAbsent(): void
    {
        $this->rateStore()->reset('a');
        self::assertSame(1, $this->rateStore()->increment('a', 60000, 100)->count);
    }
}
