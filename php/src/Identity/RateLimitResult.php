<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** A fixed-window decision and retry information in milliseconds. */
final readonly class RateLimitResult
{
    /** Describe the window after counting this request. */
    public function __construct(
        /** Whether the request fits the budget. */
        public bool $allowed,
        /** Hits left in the current window. */
        public int $remaining,
        /** Monotonic time at which the window expires. */
        public int $resetAtMs,
        /** Delay required before retrying, zero on success. */
        public int $retryAfterMs,
    ) {}
}
