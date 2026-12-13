<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Audit-only failure classification for email codes. */
enum SignInCodeFailureReason: string
{
    /** Mailbox has no known owner. */
    case UnknownEmail = 'unknown_email';
    /** Attempt budget exhausted. */
    case Locked = 'locked';
    /** Deadline reached. */
    case Expired = 'expired';
    /** No matching code. */
    case Invalid = 'invalid';
}
