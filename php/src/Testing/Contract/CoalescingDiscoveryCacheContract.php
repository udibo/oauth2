<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Client\DiscoveryCacheEntry;

/**
 * Exercise a cache with simultaneous misses using real PHP fibers.
 * @phpstan-require-extends TestCase
 */
trait CoalescingDiscoveryCacheContract
{
    use DiscoveryCacheContract;

    /** Run callbacks scheduled by the cache after the owner completes. */
    abstract protected function drainDiscoveryWaiters(): void;

    /** [contract:discovery-cache/gives-overlapping-caller-loads-metadata] */
    public function testDiscoveryShared(): void
    {
        $this->overlapDiscovery(false, false);
    }

    /** [contract:discovery-cache/gives-overlapping-caller-failed-loads] */
    public function testDiscoverySharedFailure(): void
    {
        $this->overlapDiscovery(true, false);
    }

    /** [contract:discovery-cache/cancelling-follower-preserves-load] */
    public function testDiscoveryWithdraw(): void
    {
        $this->overlapDiscovery(false, true);
    }

    private function overlapDiscovery(bool $fail, bool $withdraw): void
    {
        $cache = $this->discoveryCache();
        $issuer = 'https://contract.example';
        $calls = 0;
        $load = function () use (&$calls, $fail): \stdClass {
            if (++$calls === 1) {
                \Fiber::suspend();
                if ($fail) {
                    throw new \RuntimeException('shared failure');
                }
            }
            return $this->discoveryDocument();
        };
        $resolve = static function () use ($cache, $issuer, $load): DiscoveryCacheEntry|\RuntimeException {
            try {
                return $cache->resolve($issuer, $load);
            } catch (\RuntimeException $error) {
                return $error;
            }
        };
        $first = new \Fiber($resolve);
        $second = new \Fiber($resolve);
        $first->start();
        $second->start();
        self::assertTrue($second->isSuspended());
        self::assertSame(1, $calls);
        if ($withdraw) {
            $second->throw(new \RuntimeException('withdrawn'));
        }
        $first->resume();
        $this->drainDiscoveryWaiters();
        foreach ([$first->getReturn(),$second->getReturn()] as $index => $result) {
            if ($fail || ($withdraw && $index === 1)) {
                self::assertInstanceOf(\RuntimeException::class, $result);
                self::assertSame($fail ? 'shared failure' : 'withdrawn', $result->getMessage());
            } else {
                self::assertInstanceOf(DiscoveryCacheEntry::class, $result);
                self::assertEquals($this->discoveryDocument(), $result->metadata());
            }
        }
        self::assertEquals($this->discoveryDocument(), $cache->resolve($issuer, $load)->metadata());
        self::assertSame($fail ? 2 : 1, $calls);
    }
}
