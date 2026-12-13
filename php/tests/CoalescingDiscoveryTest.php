<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Revolt\EventLoop\{Driver, DriverFactory};
use Udibo\OAuth2\Client\{CoalescingDiscoveryCache, DiscoveryCacheInterface, MemoryDiscoveryCache};
use Udibo\OAuth2\Testing\ManualClock;

final class CoalescingDiscoveryTest extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\CoalescingDiscoveryCacheContract;

    private Driver $driver;

    protected function discoveryCache(): DiscoveryCacheInterface
    {
        $this->driver = (new DriverFactory())->create();
        return new CoalescingDiscoveryCache(new MemoryDiscoveryCache(new ManualClock(new DateTimeImmutable('@123'))), $this->driver);
    }

    protected function drainDiscoveryWaiters(): void
    {
        $this->driver->run();
    }

    public function testRecursiveDiscovery(): void
    {
        $cache = $this->discoveryCache();
        $this->expectException(LogicException::class);
        $cache->resolve('a', fn() => $cache->resolve('a', fn() => new stdClass())->metadata());
    }

    public function testQueuedWithdrawalLeavesOtherFollowersIntact(): void
    {
        $cache = $this->discoveryCache();
        $issuer = 'https://contract.example';
        $resolve = fn() => $cache->resolve($issuer, function () {
            Fiber::suspend();
            return $this->discoveryDocument();
        });
        $owner = new Fiber($resolve);
        $first = new Fiber(function () use ($resolve, &$withdraw) {
            $withdraw = $this->driver->getSuspension();
            try {
                return $resolve();
            } catch (RuntimeException $error) {
                return $error->getMessage();
            }
        });
        $other = new Fiber($resolve);
        $owner->start();
        $first->start();
        $other->start();
        $withdraw->throw(new RuntimeException('withdrawn'));
        $owner->resume();
        $this->drainDiscoveryWaiters();
        self::assertSame('withdrawn', $first->getReturn());
        self::assertSame($owner->getReturn(), $other->getReturn());
    }

    public function testDiscoveryMissingDriver(): void
    {
        $this->expectExceptionMessage('revolt/event-loop');
        new CoalescingDiscoveryCache($this->discoveryCache());
    }
}
