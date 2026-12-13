<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Read-only account lock snapshot. */
final readonly class LockoutStatus
{
    /** True when the snapshot has an active deadline. */
    public bool $locked;

    /** Describe the account at the time of observation. */
    public function __construct(
        /** Attempts currently counted. */
        public int $failures,
        /** Active deadline at the time of observation. */
        public ?\DateTimeImmutable $lockedUntil,
    ) {
        $this->locked = $lockedUntil !== null;
    }
}
