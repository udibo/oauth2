<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Store\RateLimitStoreInterface;

/** Fixed windows shared by all workers connected to the same store. */
final readonly class DefaultRateLimiter implements RateLimiterInterface
{
    /** Allow ten attempts in fifteen minutes by default.
     * @param null|\Closure():int $monotonicMs Milliseconds on one origin shared by every host using the store; defaults to Unix time.
     */
    public function __construct(private RateLimitStoreInterface $store, private ?\Closure $monotonicMs = null, private int $limit = 10, private int $windowMs = 900000)
    {
        if ($limit < 1 || $windowMs < 1) {
            throw new \InvalidArgumentException('Expected a positive limit and window');
        }
    }
    /** Increment before granting access, including on denied requests. */
    public function check(string $key): RateLimitResult
    {
        $now = $this->monotonicMs === null ? (int) floor(microtime(true) * 1000) : ($this->monotonicMs)();
        $hit = $this->store->increment($key, min($this->windowMs, PHP_INT_MAX - max($now, 0)), $now);
        $allowed = $hit->count <= $this->limit;
        return new RateLimitResult($allowed, max(0, $this->limit - $hit->count), $hit->resetAtMs, $allowed ? 0 : max(1, $hit->resetAtMs - $now));
    }
    /** Discard a single budget. */
    public function reset(string $key): void
    {
        $this->store->reset($key);
    }
}
