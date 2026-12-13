<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Count attempts in a shared budget. */
interface RateLimiterInterface
{
    /** Record an attempt and return its decision. */
    public function check(string $key): RateLimitResult;
    /** Forget the current window for a proven identity. */
    public function reset(string $key): void;
}
