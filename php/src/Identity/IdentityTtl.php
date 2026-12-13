<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Lifetimes for account management links in milliseconds. */
final readonly class IdentityTtl
{
    /** Set positive durations independently for each flow. */
    public function __construct(
        /** Time to replace a password. */
        public int $passwordResetMs = 3600000,
        /** Time to verify a mailbox. */
        public int $emailVerificationMs = 86400000,
        /** Time to clear a lock. */
        public int $accountUnlockMs = 3600000,
        /** Browser sign-in link lifetime. */
        public int $signInLinkMs = 900000,
    ) {
        if (min($passwordResetMs, $emailVerificationMs, $accountUnlockMs, $signInLinkMs) < 1) {
            throw new \InvalidArgumentException('Invalid link lifetime');
        }
    }
}
