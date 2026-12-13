<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** How the ID token's authorized party binds the remote client. */
enum AzpPolicy: string
{
    /** Require a matching azp when supplied or when aud names multiple clients. */
    case Conditional = 'conditional';
    /** Permit cross-client authorization while still requiring this client in aud. */
    case Ignore = 'ignore';
}
