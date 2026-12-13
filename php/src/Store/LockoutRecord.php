<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Account sign-in attempts and optional lock deadline. */
final readonly class LockoutRecord
{
    /** Take an immutable snapshot of the account's counter. */
    public function __construct(
        /** Number of attempts counted. */
        public int $failures,
        /** Exclusive end of the lock at the time of observation. */
        public ?\DateTimeImmutable $lockedUntil = null,
    ) {
        if ($failures < 0) {
            throw new \InvalidArgumentException('Negative attempt count');
        }
    }

    /** Return only an active deadline. */
    public function activeUntil(\DateTimeImmutable $now): ?\DateTimeImmutable
    {
        return $this->lockedUntil !== null && $this->lockedUntil > $now ? $this->lockedUntil : null;
    }
}
