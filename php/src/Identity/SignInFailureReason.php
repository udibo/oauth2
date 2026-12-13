<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Internal classifications for a rejected sign-in. */
enum SignInFailureReason: string
{
    /** No matching account. */
    case UnknownIdentifier = 'unknown_identifier';
    /** Verification unavailable. */
    case NotChecked = 'not_checked';
    /** Account without a password. */
    case NoPassword = 'no_password';
    /** Credential mismatch. */
    case WrongPassword = 'wrong_password';
}
