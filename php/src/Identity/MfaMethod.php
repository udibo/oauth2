<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Second factor accepted for an account. */
enum MfaMethod: string
{
    /** Authenticator code. */
    case Totp = 'totp';
    /** Single-use recovery code. */
    case Recovery = 'recovery';
}
