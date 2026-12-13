<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Internal reason for a refused or incomplete account action. */
enum LinkFailureReason: string
{
    /** Invalid or already claimed link. */
    case Invalid = 'invalid';
    /** Expired link. */
    case Expired = 'expired';
    /** Reset credential unavailable. */
    case InvalidToken = 'invalid_token';
    /** Password could not be replaced. */
    case CredentialWriteFailed = 'credential_write_failed';
    /** Lockout store could not be reset. */
    case LockoutResetFailed = 'lockout_reset_failed';
    /** External session revocation failed after password replacement. */
    case SessionRevocationFailed = 'session_revocation_failed';
    /** Browser proof did not match. */
    case OtherBrowser = 'other_browser';
}
