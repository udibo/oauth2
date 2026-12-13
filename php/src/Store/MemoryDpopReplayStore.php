<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Expiry;

/** Single-worker replay cache. Use a shared store across workers. */
final class MemoryDpopReplayStore implements DpopReplayStoreInterface
{
    /** @var array<string,\DateTimeImmutable> */
    private array $spent = [];
    private int $nextSweep = 0;

    /** The clock determines when keys may be reclaimed. */
    public function __construct(private readonly ClockInterface $clock) {}

    /** Claim a fresh or expired proof key without yielding. */
    public function spend(string $key, \DateTimeImmutable $expiresAt): bool
    {
        $now = $this->clock->now();
        if ($now->getTimestamp() >= $this->nextSweep) {
            $this->nextSweep = $now->getTimestamp() + 60;
            foreach ($this->spent as $id => $until) {
                if (Expiry::stored($until, $now)) {
                    unset($this->spent[$id]);
                }
            }
        }
        if (isset($this->spent[$key]) && !Expiry::stored($this->spent[$key], $now)) {
            return false;
        }
        $this->spent[$key] = $expiresAt;
        return true;
    }
}
