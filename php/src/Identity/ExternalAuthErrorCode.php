<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Why an external sign-in attempt failed. */
enum ExternalAuthErrorCode: string
{
    /** The provider or callback configuration is invalid. */
    case Configuration = 'configuration';
    /** The upstream provider refused or could not complete the request. */
    case ProviderError = 'provider_error';
    /** The callback is malformed or names another issuer. */
    case InvalidCallback = 'invalid_callback';
    /** The callback does not belong to this browser. */
    case StateMismatch = 'state_mismatch';
    /** The attempt is too old or from the future. */
    case TransientExpired = 'transient_expired';
    /** The ID token is not bound to this attempt. */
    case NonceMismatch = 'nonce_mismatch';
}
