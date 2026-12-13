<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Shared single-use claims for signed messages. */
interface ReplayStoreInterface
{
    /** Atomically claim a domain-separated digest until expiry. Return false on replay. */
    public function spend(string $key, \DateTimeImmutable $expiresAt): bool;
}
