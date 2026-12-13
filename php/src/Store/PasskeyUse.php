<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Verified assertion and the counter observed before verification. */
final readonly class PasskeyUse
{
    /** Preserve zero counters for synced passkeys. */
    public function __construct(
        /** Counter the caller read before verification. */
        public int $previousSignCount,
        /** Counter the authenticator supplied. */
        public int $signCount,
        /** Latest backup flag. */
        public bool $backedUp,
        /** Assertion instant. */
        public \DateTimeImmutable $usedAt,
    ) {
        if (min($previousSignCount, $signCount) < 0 || max($previousSignCount, $signCount) > 0xffffffff) {
            throw new \InvalidArgumentException('Invalid signature count');
        }
    }
}
