<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Result of a single counted attempt. */
final readonly class LockoutFailureResult
{
    /** Whether this account is locked. */
    public bool $locked;

    /** Report whether this attempt reached the threshold. */
    public function __construct(
        /** Count allocated to this attempt. */
        public int $failures,
        /** True only for the reservation that reached the lock threshold. */
        public bool $justLocked,
        /** Active deadline at the time of observation. */
        public ?\DateTimeImmutable $lockedUntil,
    ) {
        $this->locked = $lockedUntil !== null;
    }
}
