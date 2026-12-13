<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Identity lifecycle notifications. */
enum IdentityEventType: string
{
    /** Account created. */
    case SignUp = 'sign_up';
    /** Identifier budget exhausted. */
    case SignInRateLimited = 'sign_in.rate_limited';
    /** Credentials accepted. */
    case SignInSucceeded = 'sign_in.succeeded';
    /** Account already locked. */
    case SignInLocked = 'sign_in.locked';
    /** Password sign-in rejected. */
    case SignInFailed = 'sign_in.failed';
    /** Failure budget exhausted. */
    case Lockout = 'lockout';
}
