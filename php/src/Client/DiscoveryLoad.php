<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Revolt\EventLoop\{Driver, Suspension};

/** @internal One driver's followers. The initiating caller owns the load. */
final class DiscoveryLoad
{
    /** @var array<int,Suspension<mixed>> */
    private array $waiters = [];
    public ?DiscoveryCacheEntry $entry = null;
    public ?\Throwable $error = null;

    /** @param \Fiber<mixed,mixed,mixed,mixed>|null $owner */
    public function __construct(private readonly ?\Fiber $owner) {}

    public function wait(Driver $driver): DiscoveryCacheEntry
    {
        if (\Fiber::getCurrent() === $this->owner) {
            throw new \LogicException('Recursive issuer load');
        }
        $waiter = $driver->getSuspension();
        $id = spl_object_id($waiter);
        $this->waiters[$id] = $waiter;
        try {
            $waiter->suspend();
        } finally {
            unset($this->waiters[$id]);
        }
        return $this->entry ?? throw $this->error ?? new \LogicException('Interrupted discovery load');
    }

    public function wake(): void
    {
        foreach ($this->waiters as $waiter) {
            try {
                $waiter->resume();
            } catch (\Error) {
                // Revolt marks a cancelled suspension settled before the queued
                // follower can run its finally. Continue waking the other callers.
                continue;
            }
        }
    }
}
