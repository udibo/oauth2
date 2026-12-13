<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal One immutable issuance, live or tombstoned. */
final readonly class TokenRow
{
    public function __construct(public StoredToken $token, public bool $live, public ?\DateTimeImmutable $rotatedAt = null) {}
}
