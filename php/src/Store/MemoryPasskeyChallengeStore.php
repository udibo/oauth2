<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Expiry;
use Udibo\OAuth2\Secret;

/** Short-lived WebAuthn challenges for one worker. */
final class MemoryPasskeyChallengeStore implements PasskeyChallengeStoreInterface
{
    /** @var array<string,PasskeyChallenge> */
    private array $records = [];

    /** Supply the verifier clock and a positive bound for unclaimed ceremonies. */
    public function __construct(private readonly ClockInterface $clock, private readonly int $capacity = 10000)
    {
        if ($capacity < 1) {
            throw new \InvalidArgumentException('Expected a positive passkey challenge capacity');
        }
    }

    /** Prune expired entries at capacity. Never evict a live ceremony to make room. */
    public function put(#[\SensitiveParameter] string $ceremonyId, PasskeyChallenge $challenge): void
    {
        $slot = CeremonySlot::of($ceremonyId);
        if (count($this->records) >= $this->capacity) {
            $now = $this->clock->now();
            foreach ($this->records as $key => $record) {
                if (Expiry::stored($record->expiresAt, $now)) {
                    unset($this->records[$key]);
                }
            }
            if (count($this->records) >= $this->capacity) {
                throw new \OverflowException('Too many pending passkey ceremonies');
            }
        }
        $this->records[$slot] = $challenge;
    }

    /** Take at most one record without yielding. */
    public function take(#[\SensitiveParameter] string $ceremonyId): ?PasskeyChallenge
    {
        if ($ceremonyId === '' || $ceremonyId === Secret::PLACEHOLDER) {
            return null;
        }
        $slot = CeremonySlot::of($ceremonyId);
        $record = $this->records[$slot] ?? null;
        unset($this->records[$slot]);
        return $record !== null && !Expiry::stored($record->expiresAt, $this->clock->now()) ? $record : null;
    }
}
