<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Shared atomic replay protection for RFC 9449 proofs. */
interface DpopReplayStoreInterface extends ReplayStoreInterface
{
    /** Claim a key until its expiry. Return false if an unexpired claim exists. */
    public function spend(string $key, \DateTimeImmutable $expiresAt): bool;
}
