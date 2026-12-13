<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Atomic attempt accounting shared by the workers that verify credentials. */
interface LockoutStoreInterface
{
    /** Read an account snapshot, if any. */
    public function get(string $userId, \DateTimeImmutable $now): ?LockoutRecord;

    /** Count an attempt once, starting over after an expired lock. */
    public function increment(string $userId, \DateTimeImmutable $now): LockoutRecord;

    /** Replace the account snapshot. */
    public function set(string $userId, LockoutRecord $record): void;

    /** Set a deadline only if the observed count still stands. Return null for a lost reservation. */
    public function lock(string $userId, LockoutRecord $record, \DateTimeImmutable $now): ?\DateTimeImmutable;

    /** Take back one attempt and remove the lock below the threshold. */
    public function release(string $userId, int $maxAttempts, \DateTimeImmutable $now): void;

    /** Remove both the failure count and the deadline. */
    public function clear(string $userId): void;
}
