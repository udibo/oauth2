<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Outcome of a single code submission. */
enum VerifyOtpResult: string
{
    /** The claimant spent the matching code. */
    case Success = 'success';
    /** No matching credential. */
    case Invalid = 'invalid';
    /** Past the code lifetime. */
    case Expired = 'expired';
    /** Attempt budget exhausted. */
    case Locked = 'locked';
}
