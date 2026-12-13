<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Immutable snapshot returned by one atomic increment. */
final readonly class RateLimitWindow
{
    /** Capture the count after this hit and the original window boundary. */
    public function __construct(
        /** Hits in the window, including this one. */
        public int $count,
        /** Exclusive end in monotonic milliseconds. */
        public int $resetAtMs,
    ) {}
}
