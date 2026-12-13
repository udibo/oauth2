<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Stable identity failures and their HTTP mappings. */
enum IdentityErrorCode: string
{
    /** The supplied credentials did not authenticate. */
    case InvalidCredentials = 'invalid_credentials';
    /** The presented token is unusable. */
    case InvalidToken = 'invalid_token';
    /** The operation must wait for a new attempt budget. */
    case RateLimited = 'rate_limited';
    /** The password failed the configured strength policy. */
    case WeakPassword = 'weak_password';
    /** A lookup key is already in use. */
    case IdentifierTaken = 'identifier_taken';
    /** Verification is required for the current mailbox. */
    case EmailNotVerified = 'email_not_verified';
    /** No second factor is active. */
    case MfaNotEnrolled = 'mfa_not_enrolled';
    /** A second factor is already active. */
    case MfaAlreadyEnrolled = 'mfa_already_enrolled';
    /** No further passkeys may be added. */
    case PasskeyLimitReached = 'passkey_limit_reached';
    /** No matching passkey was registered. */
    case PasskeyNotRegistered = 'passkey_not_registered';
    /** The challenge response was rejected. */
    case CaptchaFailed = 'captcha_failed';
    /** The requesting origin is not permitted. */
    case ForbiddenOrigin = 'forbidden_origin';

    /** Return the status for an identity endpoint failure. */
    public function status(): int
    {
        return match ($this) {
            self::InvalidCredentials => 401,
            self::InvalidToken => 400,
            self::RateLimited => 429,
            self::WeakPassword => 422,
            self::EmailNotVerified, self::CaptchaFailed, self::ForbiddenOrigin => 403,
            self::IdentifierTaken, self::MfaNotEnrolled, self::MfaAlreadyEnrolled,
            self::PasskeyLimitReached, self::PasskeyNotRegistered => 409,
        };
    }
}
