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

    /** Supply the same wall clock used by the verifier. */
    public function __construct(private readonly ClockInterface $clock) {}

    /** Drop expired entries and store the new challenge. */
    public function put(#[\SensitiveParameter] string $ceremonyId, PasskeyChallenge $challenge): void
    {
        $slot = CeremonySlot::of($ceremonyId);
        $now = $this->clock->now();
        foreach ($this->records as $key => $record) {
            if (Expiry::stored($record->expiresAt, $now)) {
                unset($this->records[$key]);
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
        return $record;
    }
}
