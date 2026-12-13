<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;

/** Per-worker least-recently-used cache. Wrap with CoalescingDiscoveryCache for overlapping fiber loads. */
final class MemoryDiscoveryCache implements DiscoveryCacheInterface
{
    /** Default freshness window of one hour in milliseconds. */
    public const int DEFAULT_TTL_MS = 3600000;
    /** Default maximum number of issuer documents. */
    public const int DEFAULT_MAX_ENTRIES = 100;
    /** @var array<string,DiscoveryCacheEntry> */
    private array $entries = [];
    private readonly DiscoveryPolicy $policy;

    /** Use null for no expiry, or zero to bypass retention. */
    public function __construct(
        private readonly ClockInterface $clock,
        ?int $ttlMs = self::DEFAULT_TTL_MS,
        private readonly int $maxEntries = self::DEFAULT_MAX_ENTRIES,
    ) {
        if ($maxEntries < 0) {
            throw new \InvalidArgumentException('Negative discovery capacity');
        }
        $this->policy = new DiscoveryPolicy($clock, $ttlMs);
    }

    /** Serve a fresh entry or load and snapshot validated metadata. */
    public function resolve(string $issuer, \Closure $load): DiscoveryCacheEntry
    {
        $key = DiscoveryPolicy::key($issuer);
        $now = $this->clock->now();
        $entry = $this->entries[$key] ?? null;
        unset($this->entries[$key]);
        if ($entry !== null && ($entry->expiresAt === null || $entry->expiresAt > $now)) {
            return $this->entries[$key] = $entry;
        }
        $entry = $this->policy->load($key, $load());
        $now = $this->clock->now();
        foreach ($this->entries as $id => $cached) {
            if ($cached->expiresAt !== null && $cached->expiresAt <= $now) {
                unset($this->entries[$id]);
            }
        }
        unset($this->entries[$key]);
        if ($entry->expiresAt === null || $entry->expiresAt > $now) {
            $this->entries[$key] = $entry;
        }
        while (count($this->entries) > $this->maxEntries) {
            unset($this->entries[array_key_first($this->entries)]);
        }
        return $entry;
    }

    /** Forget an issuer's cached metadata. */
    public function delete(string $issuer): void
    {
        unset($this->entries[DiscoveryPolicy::key($issuer)]);
    }

    /** Forget every cached document. */
    public function clear(): void
    {
        $this->entries = [];
    }
}
