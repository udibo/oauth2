<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Revolt\EventLoop\Driver;

/** Share overlapping same-issuer loads within one Revolt driver. */
final class CoalescingDiscoveryCache implements DiscoveryCacheInterface
{
    /** @var array<string,DiscoveryLoad> */
    private array $loads = [];

    private readonly Driver $driver;

    /** Pass the worker's event loop driver from revolt/event-loop. */
    public function __construct(
        private readonly DiscoveryCacheInterface $cache,
        ?Driver $driver = null,
    ) {
        $this->driver = $driver ?? throw new \InvalidArgumentException('Install revolt/event-loop and pass the worker driver');
    }

    /** Share both success and failure. A departing follower leaves the owner's load intact. */
    public function resolve(string $issuer, \Closure $load): DiscoveryCacheEntry
    {
        $key = DiscoveryPolicy::key($issuer);
        if (isset($this->loads[$key])) {
            return $this->loads[$key]->wait($this->driver);
        }
        $pending = $this->loads[$key] = new DiscoveryLoad(\Fiber::getCurrent());
        try {
            return $pending->entry = $this->cache->resolve($issuer, $load);
        } catch (\Throwable $error) {
            $pending->error = $error;
            throw $error;
        } finally {
            unset($this->loads[$key]);
            $pending->wake();
        }
    }
}
