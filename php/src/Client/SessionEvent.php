<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Session changes reported to the observer supplied to DirectClient. */
enum SessionEvent: string
{
    /** A new authorization or device flow completed. */
    case Authenticated = 'authenticated';
    /** An access token was renewed. */
    case TokenRefreshed = 'token_refreshed';
    /** Application-owned session clearing succeeded. */
    case LoggedOut = 'logged_out';
    /** A token exchange failed without a confirmed logout. */
    case Error = 'error';
}
