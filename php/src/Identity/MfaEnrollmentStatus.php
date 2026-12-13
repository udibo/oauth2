<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** State of an account's authenticator. */
enum MfaEnrollmentStatus: string
{
    /** No enrollment. */
    case None = 'none';
    /** Awaiting proof from the authenticator. */
    case Pending = 'pending';
    /** Confirmed authenticator. */
    case Active = 'active';
}
