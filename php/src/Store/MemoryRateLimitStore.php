<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Single-worker store capped at 10,000 windows. Evict lapsed windows before cold counters. */
final class MemoryRateLimitStore implements RateLimitStoreInterface
{
    private const MAX_ENTRIES = 10000;

    /** @var array<string,RateLimitWindow> */
    private array $windows = [];
    private int $writes = 0;

    /** Count one hit without extending a live window. */
    public function increment(string $key, int $windowMs, int $nowMs): RateLimitWindow
    {
        if ($windowMs <= 0 || $nowMs > PHP_INT_MAX - $windowMs) {
            throw new \InvalidArgumentException('Invalid rate window');
        }
        $old = $this->windows[$key] ?? null;
        $window = $old === null || $old->resetAtMs <= $nowMs
            ? new RateLimitWindow(1, $nowMs + $windowMs)
            : new RateLimitWindow($old->count + 1, $old->resetAtMs);
        $this->windows[$key] = $window;
        if (++$this->writes >= 1000 || count($this->windows) > self::MAX_ENTRIES) {
            $this->writes = 0;
            foreach ($this->windows as $id => $value) {
                if ($value->resetAtMs <= $nowMs) {
                    unset($this->windows[$id]);
                }
            }
            if (count($this->windows) > self::MAX_ENTRIES) {
                $ordered = $this->windows;
                uasort($ordered, static fn(RateLimitWindow $a, RateLimitWindow $b): int => [$a->count, $a->resetAtMs] <=> [$b->count, $b->resetAtMs]);
                foreach (array_slice(array_keys($ordered), 0, count($ordered) - 9000) as $id) {
                    unset($this->windows[$id]);
                }
            }
        }
        return $window;
    }

    /** Forget the corresponding window, if present. */
    public function reset(string $key): void
    {
        unset($this->windows[$key]);
    }

    /** Number of windows currently retained. */
    public function size(): int
    {
        return count($this->windows);
    }
}
