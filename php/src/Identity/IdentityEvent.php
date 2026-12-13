<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** A credential-free notification for an application audit callback. */
final readonly class IdentityEvent
{
    /** Describe a sign-up or sign-in decision. */
    public function __construct(
        /** Stable event name. */
        public IdentityEventType $type,
        /** Account ID if the account is known. */
        public ?string $userId = null,
        /** Canonical identifier used for this lookup. */
        public ?string $identifier = null,
        /** Classification of a rejected attempt. */
        public ?SignInFailureReason $reason = null,
        /** Whether protection blocked the attempt. */
        public ?bool $enforced = null,
        /** Delay until another attempt is permitted. */
        public ?int $retryAfterMs = null,
        /** Lockout details for an attempt which exhausted the budget. */
        public ?LockoutFailureResult $lockout = null,
    ) {}
}
