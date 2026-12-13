<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\DefaultAccountLockout;
use Udibo\OAuth2\Store\{Database, LockoutRecord, MemoryLockoutStore};
use Udibo\OAuth2\Testing\ManualClock;

final class LockoutConfigurationTest extends TestCase
{
    public function testDateConversion(): void
    {
        foreach ([-1, -1000, 0, 999, PHP_INT_MAX] as $value) {
            self::assertSame($value, Database::ms(Database::instant($value)));
        }
    }

    public function testLockoutOptions(): void
    {
        $clock = new ManualClock(Database::instant(123));
        $store = new MemoryLockoutStore($clock);
        self::assertSame(1, (new DefaultAccountLockout($store, $clock))->recordFailure('u')->failures);
        foreach ([
            fn() => new LockoutRecord(-1),
            fn() => new DefaultAccountLockout($store, $clock, 0),
            fn() => new MemoryLockoutStore($clock, maxEntries: 0),
            fn() => $store->lock('u', new LockoutRecord(1), $clock->now()),
        ] as $bad) {
            try {
                $bad();
                self::fail('Expected invalid lockout options');
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
