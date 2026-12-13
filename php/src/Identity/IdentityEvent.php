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
        public SignInFailureReason|LinkFailureReason|SignInCodeFailureReason|MfaVerifyFailureReason|PasskeyRegistrationFailureReason|PasskeyVerifyFailureReason|null $reason = null,
        /** Whether protection blocked the attempt. */
        public ?bool $enforced = null,
        /** Delay until another attempt is permitted. */
        public ?int $retryAfterMs = null,
        /** Lockout details for an attempt which exhausted the budget. */
        public ?LockoutFailureResult $lockout = null,
        /** Address used in the request. */
        public ?string $email = null,
        /** Number of sessions revoked by a password reset. */
        public ?int $sessionsRevoked = null,
        /** Failed notification hook. */
        public ?string $hook = null,
        /** Whether the credential was voided after failed delivery. */
        public ?bool $invalidated = null,
        /** Credential type that could not be issued. */
        public ?string $flow = null,
        /** Sanitized operational message. */
        public ?string $error = null,
        /** Source verifier after successful password migration. */
        public ?string $verifierId = null,
        /** Successful second factor. */
        public ?MfaMethod $method = null,
        /** Unspent recovery codes after a recovery sign-in. */
        public ?int $remainingRecoveryCodes = null,
        /** Name of a policy check that could not run. */
        public ?string $validator = null,
        /** Whether the policy allowed an unavailable check. */
        public ?bool $failedOpen = null,
        /** Public credential involved in a ceremony. */
        public ?string $credentialId = null,
        /** Whether the credential is eligible for backup. */
        public ?bool $multiDevice = null,
        /** Whether the authenticator verified its user. */
        public ?bool $userVerified = null,
    ) {}
}
