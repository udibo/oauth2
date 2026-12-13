<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Operation completed before the application creates a session. */
enum IdentityAction: string
{
    /** Account registered. */
    case SignUp = 'signUp';
    /** Password verified. */
    case SignIn = 'signIn';
}
