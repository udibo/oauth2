<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\AuthRequestRecord;

/** Pending sign-ins for one client in a single worker. */
final class MemoryAuthRequestStorage implements AuthRequestStorageInterface
{
    /** @var array<string,AuthRequestRecord> */
    private array $requests = [];
    private readonly AuthRequestLimits $limits;

    /** Supply a clock and optional limits. Null explicitly disables the corresponding limit. */
    public function __construct(private readonly ClockInterface $clock, ?int $ttlMs = 600000, ?int $maxEntries = 1000)
    {
        $this->limits = new AuthRequestLimits($ttlMs, $maxEntries);
    }

    /** Read the pending record. */
    public function get(#[\SensitiveParameter] string $state): ?AuthRequestRecord
    {
        return $this->requests[AuthRequestLimits::slot($state) ?? ''] ?? null;
    }

    /** Prune expired records, then retain the newest requests in insertion order. */
    public function set(#[\SensitiveParameter] string $state, #[\SensitiveParameter] AuthRequestRecord $value): void
    {
        $slot = AuthRequestLimits::slot($state) ?? throw new \InvalidArgumentException('Expected state');
        if ($this->limits->ttlMs !== null) {
            $cutoff = Database::ms($this->clock->now()) - $this->limits->ttlMs;
            foreach ($this->requests as $key => $record) {
                if (Database::ms($record->createdAt) < $cutoff) {
                    unset($this->requests[$key]);
                }
            }
        }
        unset($this->requests[$slot]);
        $this->requests[$slot] = $value;
        if ($this->limits->maxEntries !== null && count($this->requests) > $this->limits->maxEntries) {
            unset($this->requests[array_key_first($this->requests)]);
        }
    }

    /** Claim the state in one synchronous operation. */
    public function take(#[\SensitiveParameter] string $state): ?AuthRequestRecord
    {
        $record = $this->get($state);
        $this->delete($state);
        return $record;
    }

    /** Remove one request. */
    public function delete(#[\SensitiveParameter] string $state): void
    {
        unset($this->requests[AuthRequestLimits::slot($state) ?? '']);
    }

    /** Clear this client's requests. */
    public function clear(): void
    {
        $this->requests = [];
    }
}
