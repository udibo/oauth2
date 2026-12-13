<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use Udibo\OAuth2\Store\DpopReplayStoreInterface;
use PHPUnit\Framework\TestCase;

/**
 * Add to a PHPUnit test case with a fresh store per test and a fixed fixture clock.
 * @phpstan-require-extends TestCase
 */
trait DpopReplayStoreContract
{
    /** Return a handle to this test's store. */
    abstract protected function replayStore(): DpopReplayStoreInterface;

    /** Read the fixture clock. */
    abstract protected function replayNow(): \DateTimeImmutable;

    /**
     * Start independent workers at a barrier and return their spend results.
     * @return list<bool>
     */
    abstract protected function raceSpends(string $key, \DateTimeImmutable $expiry, int $workers): array;

    /** [contract:dpop-replay-store/spends-key-once] */
    public function testReplayOnce(): void
    {
        $later = $this->replayNow()->modify('+60 seconds');
        self::assertTrue($this->replayStore()->spend('jkt:one', $later));
        self::assertFalse($this->replayStore()->spend('jkt:one', $later));
    }

    /** [contract:dpop-replay-store/spends-distinct-keys-independently] */
    public function testDistinctProofKeys(): void
    {
        foreach (['jkt:one', 'jkt:two', 'other:one'] as $key) {
            self::assertTrue($this->replayStore()->spend($key, $this->replayNow()->modify('+60 seconds')));
        }
    }

    /** [contract:dpop-replay-store/lets-exactly-concurrent-spends-key] */
    public function testRaceProofKey(): void
    {
        $results = $this->raceSpends('jkt:race', $this->replayNow()->modify('+60 seconds'), 16);
        self::assertCount(16, $results);
        self::assertFalse($this->replayStore()->spend('jkt:race', $this->replayNow()->modify('+60 seconds')));
        self::assertCount(1, array_filter($results, static fn(bool $result): bool => $result));
    }

    /** [contract:dpop-replay-store/spends-key-again-once-record] */
    public function testExpiredProofKey(): void
    {
        self::assertTrue($this->replayStore()->spend('jkt:expired', $this->replayNow()->modify('-1 second')));
        self::assertTrue($this->replayStore()->spend('jkt:expired', $this->replayNow()->modify('+60 seconds')));
    }
}
