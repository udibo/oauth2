<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Result of registering a public credential. */
enum PasskeyAddResult: string
{
    /** A new credential was stored. */
    case Added = 'added';
    /** The identifier already belongs to a credential. */
    case Duplicate = 'duplicate';
    /** The owner cannot add more passkeys. */
    case LimitReached = 'limit_reached';
}
