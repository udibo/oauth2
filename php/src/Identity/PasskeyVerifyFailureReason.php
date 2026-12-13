<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Reasons a WebAuthn assertion was refused. */
enum PasskeyVerifyFailureReason: string
{
    /** The response did not match the ceremony or failed verification. */
    case Invalid = 'invalid';
    /** The challenge expired, was consumed or could not be found. */
    case ExpiredChallenge = 'expired_challenge';
    /** The credential was not registered for this relying party. */
    case UnknownPasskey = 'unknown_passkey';
    /** The authenticator counter failed to advance. */
    case SignCount = 'sign_count';
    /** Another operation updated the stored credential first. */
    case Replayed = 'replayed';
}
