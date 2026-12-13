<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;

/** Bounded sign-in counters for one worker. Use a shared store across workers. */
final class MemoryLockoutStore extends ReferenceLockoutStore implements \Countable
{
    /** @var array<string,array{LockoutRecord,\DateTimeImmutable}> */
    private array $entries = [];
    private int $writes = 0;

    /** Pass null for an unbounded retention time or capacity. */
    public function __construct(
        private readonly ClockInterface $clock,
        private readonly ?int $ttlMs = 86400000,
        private readonly ?int $maxEntries = 10000,
    ) {
        if (($ttlMs !== null && $ttlMs < 1) || ($maxEntries !== null && $maxEntries < 1)) {
            throw new \InvalidArgumentException('Invalid lockout store limits');
        }
    }

    /** Number of entries held before the next sweep. */
    public function count(): int
    {
        return count($this->entries);
    }

    /** Keep active locks even past the idle retention limit. */
    public function get(string $userId, \DateTimeImmutable $now): ?LockoutRecord
    {
        $key = hash('sha256', $userId);
        $entry = $this->entries[$key] ?? null;
        if ($entry !== null && $this->expired($entry[0], $entry[1], $now)) {
            unset($this->entries[$key]);
            return null;
        }
        return $entry[0] ?? null;
    }

    /** Forget an account. */
    public function clear(string $userId): void
    {
        unset($this->entries[hash('sha256', $userId)]);
    }

    protected function update(string $userId, ?\DateTimeImmutable $now, bool $touch, \Closure $edit): ?LockoutRecord
    {
        $key = hash('sha256', $userId);
        $instant = $now ?? ($this->entries[$key][1] ?? $this->clock->now());
        $current = $this->get($userId, $instant);
        $updated = $edit($current);
        if ($updated === null) {
            unset($this->entries[$key]);
            return null;
        }
        $this->entries[$key] = [$updated, $touch ? $instant : ($this->entries[$key][1] ?? $instant)];
        if ($touch || $now === null) {
            $this->collect($key, $instant);
        }
        return $updated;
    }

    private function expired(LockoutRecord $record, \DateTimeImmutable $last, \DateTimeImmutable $now): bool
    {
        return $record->activeUntil($now) === null && $this->ttlMs !== null && Database::ms($now) - Database::ms($last) >= $this->ttlMs;
    }

    private function collect(string $written, \DateTimeImmutable $now): void
    {
        $bound = $this->maxEntries ?? PHP_INT_MAX;
        if (++$this->writes < 1000 && count($this->entries) <= $bound) {
            return;
        }
        $this->writes = 0;
        $candidate = null;
        $priority = null;
        foreach ($this->entries as $key => [$record, $touched]) {
            if ($key === $written) {
                continue;
            }
            if ($this->expired($record, $touched, $now)) {
                unset($this->entries[$key]);
                continue;
            }
            $end = $record->activeUntil($now);
            // Prefer an unlocked, low-count, idle account. Otherwise evict the earliest lock.
            $rank = $end === null ? [0, $record->failures, Database::ms($touched)] : [1, Database::ms($end), 0];
            if ($priority === null || $rank < $priority) {
                $priority = $rank;
                $candidate = $key;
            }
        }
        if ($candidate !== null && count($this->entries) > $bound) {
            unset($this->entries[$candidate]);
        }
    }
}
