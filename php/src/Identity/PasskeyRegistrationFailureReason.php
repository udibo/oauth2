<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Reasons a new credential could not be registered. */
enum PasskeyRegistrationFailureReason: string
{
    /** The response did not match the ceremony or failed verification. */
    case Invalid = 'invalid';
    /** The challenge expired, was consumed or could not be found. */
    case ExpiredChallenge = 'expired_challenge';
    /** Another registration exhausted the account limit. */
    case LimitReached = 'limit_reached';
    /** This credential was already registered. */
    case Duplicate = 'duplicate';
}
