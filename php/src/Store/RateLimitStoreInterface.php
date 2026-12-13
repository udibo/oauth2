<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Fixed-window counters shared by calls to the identity service. */
interface RateLimitStoreInterface
{
    /** Atomically count a hit. Pass monotonic milliseconds using a common origin across workers. */
    public function increment(string $key, int $windowMs, int $nowMs): RateLimitWindow;

    /** Forget only this key's window. */
    public function reset(string $key): void;
}
