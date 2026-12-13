<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\Store\Database;

/** PSR-16 cache with explicit document expiry across workers. Concurrent misses load independently. */
final readonly class PsrDiscoveryCache implements DiscoveryCacheInterface
{
    private DiscoveryPolicy $policy;

    /** Use a separate namespace per transport trust boundary. */
    public function __construct(
        private CacheInterface $cache,
        private ClockInterface $clock,
        private string $namespace,
        ?int $ttlMs = MemoryDiscoveryCache::DEFAULT_TTL_MS,
    ) {
        if ($namespace === '') {
            throw new \InvalidArgumentException('Missing discovery cache namespace');
        }
        $this->policy = new DiscoveryPolicy($clock, $ttlMs);
    }

    /** Respect the original deadline even if the backend rounds its TTL up to a second. */
    public function resolve(string $issuer, \Closure $load): DiscoveryCacheEntry
    {
        $key = DiscoveryPolicy::key($issuer);
        $slot = hash('sha256', json_encode(['discovery-v1',$this->namespace,$key,$this->policy->ttlMs], JSON_THROW_ON_ERROR));
        $value = $this->cache->get($slot);
        if (is_string($value)) {
            $row = json_decode($value, depth: 513, flags: JSON_THROW_ON_ERROR);
            if (!is_array($row) || count($row) !== 2 || !$row[0] instanceof \stdClass
                || ($this->policy->ttlMs === null ? $row[1] !== null : !is_int($row[1]))) {
                throw new \UnexpectedValueException('Invalid cached discovery data');
            }
            DiscoveryPolicy::check($key, $row[0]);
            $expires = is_int($row[1]) ? Database::instant($row[1]) : null;
            if ($expires === null || $expires > $this->clock->now()) {
                return new DiscoveryCacheEntry($row[0], $expires);
            }
        }
        $entry = $this->policy->load($key, $load());
        $ttl = $this->policy->ttlMs;
        if ($ttl !== 0) {
            $ms = $entry->expiresAt === null ? null : Database::ms($entry->expiresAt);
            $json = json_encode([$entry->metadata(), $ms], JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
            $this->cache->set($slot, $json, $ttl === null ? null : intdiv($ttl - 1, 1000) + 1);
        }
        return $entry;
    }
}
