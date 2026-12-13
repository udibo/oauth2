<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Store\{Database, LockoutRecord, LockoutStoreInterface};

/** Reserve an attempt before verification to enforce the limit across concurrent workers. */
final readonly class DefaultAccountLockout implements AccountLockoutInterface
{
    /** Lock for fifteen minutes after ten counted attempts by default. */
    public function __construct(
        private LockoutStoreInterface $store,
        private ClockInterface $clock,
        private int $maxAttempts = 10,
        private int $lockDurationMs = 900000,
    ) {
        if ($maxAttempts < 1 || $lockDurationMs < 1) {
            throw new \InvalidArgumentException('Lockout limits must be positive');
        }
    }

    /** Return the stored count and an active deadline, if any. */
    public function status(string $userId): LockoutStatus
    {
        $now = $this->clock->now();
        $record = $this->store->get($userId, $now);
        return new LockoutStatus($record->failures ?? 0, $record?->activeUntil($now));
    }

    /** Count an observed failure using the reservation policy. */
    public function recordFailure(string $userId): LockoutFailureResult
    {
        return $this->reserveAttempt($userId);
    }

    /** Claim a slot before beginning expensive credential checks. */
    public function reserveAttempt(string $userId): LockoutFailureResult
    {
        $now = $this->clock->now();
        for ($attempt = 0; ; ++$attempt) {
            $record = $this->store->increment($userId, $now);
            $end = $record->activeUntil($now);
            if ($end !== null || $record->failures < $this->maxAttempts) {
                return new LockoutFailureResult($record->failures, false, $end);
            }
            $millis = Database::ms($now);
            $until = $millis > PHP_INT_MAX - $this->lockDurationMs ? PHP_INT_MAX : $millis + $this->lockDurationMs;
            $proposal = new LockoutRecord($record->failures, Database::instant($until));
            $end = $this->store->lock($userId, $proposal, $now);
            if ($end !== null || $attempt === 1) {
                return new LockoutFailureResult($record->failures, $end !== null && $record->failures === $this->maxAttempts, $end);
            }
            // A reset raced the threshold. Recount once in the fresh window.
        }
    }

    /** Return true after undoing an unchecked attempt. On successful sign-in use reset(). */
    public function releaseAttempt(string $userId): bool
    {
        $this->store->release($userId, $this->maxAttempts, $this->clock->now());
        return true;
    }

    /** Discard the counter and any lock for one account. */
    public function reset(string $userId): void
    {
        $this->store->clear($userId);
    }
}
