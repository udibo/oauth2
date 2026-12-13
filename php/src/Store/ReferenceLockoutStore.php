<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Shared lockout transitions for the reference adapters. */
abstract class ReferenceLockoutStore implements LockoutStoreInterface
{
    /**
     * @internal Apply the edit once under the account's write lock.
     * @param \Closure(?LockoutRecord):?LockoutRecord $edit
     */
    abstract protected function update(string $userId, ?\DateTimeImmutable $now, bool $touch, \Closure $edit): ?LockoutRecord;

    /** Count even attempts during an active lock without extending its end. */
    final public function increment(string $userId, \DateTimeImmutable $now): LockoutRecord
    {
        return $this->update($userId, $now, true, static function (?LockoutRecord $current) use ($now): LockoutRecord {
            if ($current === null || ($current->lockedUntil !== null && $current->lockedUntil <= $now)) {
                return new LockoutRecord(1);
            }
            return new LockoutRecord($current->failures + 1, $current->lockedUntil);
        }) ?? throw new \RuntimeException('Missing increment result');
    }

    /** Replace the count and deadline together. */
    final public function set(string $userId, LockoutRecord $record): void
    {
        $this->update($userId, null, false, static fn() => $record);
    }

    /** Retain later attempts and the first active deadline. */
    final public function lock(string $userId, LockoutRecord $record, \DateTimeImmutable $now): ?\DateTimeImmutable
    {
        if ($record->lockedUntil === null) {
            throw new \InvalidArgumentException('Missing lock deadline');
        }
        $end = null;
        $this->update($userId, $now, false, static function (?LockoutRecord $current) use ($record, $now, &$end): ?LockoutRecord {
            if ($current === null || $current->failures < $record->failures) {
                return $current;
            }
            $end = $current->activeUntil($now) ?? $record->lockedUntil;
            return new LockoutRecord($current->failures, $end);
        });
        return $end;
    }

    /** Undo a counted attempt unless its lock has already expired. */
    final public function release(string $userId, int $maxAttempts, \DateTimeImmutable $now): void
    {
        $this->update($userId, $now, false, static function (?LockoutRecord $current) use ($maxAttempts, $now): ?LockoutRecord {
            if ($current === null || ($current->lockedUntil !== null && $current->lockedUntil <= $now)) {
                return $current;
            }
            $remaining = $current->failures - 1;
            return $remaining <= 0 ? null : new LockoutRecord($remaining, $remaining >= $maxAttempts ? $current->lockedUntil : null);
        });
    }
}
