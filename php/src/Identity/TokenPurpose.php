<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Built-in uses of a single-use link. */
enum TokenPurpose: string
{
    /** Confirm the account mailbox. */
    case EmailVerification = 'email-verification';
    /** Replace an account password. */
    case PasswordReset = 'password-reset';
    /** Clear an account lock. */
    case AccountUnlock = 'account-unlock';
    /** Authenticate by email link. */
    case SignIn = 'signin';
}
