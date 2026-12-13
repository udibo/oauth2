<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Outstanding WebAuthn challenges shared by all ceremony handlers. */
interface PasskeyChallengeStoreInterface
{
    /** Store a challenge under a fresh, unguessable ceremony identifier. */
    public function put(#[\SensitiveParameter] string $ceremonyId, PasskeyChallenge $challenge): void;

    /** Atomically remove and return the challenge. The verifier checks its expiry. */
    public function take(#[\SensitiveParameter] string $ceremonyId): ?PasskeyChallenge;
}
