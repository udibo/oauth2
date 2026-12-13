<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** The operation a WebAuthn challenge authorizes. */
enum PasskeyCeremonyKind: string
{
    /** Create a new credential. */
    case Registration = 'registration';
    /** Authenticate with an existing credential. */
    case Authentication = 'authentication';
}
