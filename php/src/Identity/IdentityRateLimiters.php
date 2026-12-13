<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Optional flow-specific overrides for the shared mail limiter. */
final readonly class IdentityRateLimiters
{
    /** An omitted override uses the common limiter. */
    public function __construct(
        /** Password reset requests by folded mailbox. */
        public ?RateLimiterInterface $passwordReset = null,
        /** Verification messages per account. */
        public ?RateLimiterInterface $emailVerification = null,
        /** Unlock messages per account. */
        public ?RateLimiterInterface $accountUnlock = null,
        /** Sign-in link requests by mailbox. */
        public ?RateLimiterInterface $signInLink = null,
        /** Shared code request and submission budget. */
        public ?RateLimiterInterface $signInCode = null,
    ) {}
}
