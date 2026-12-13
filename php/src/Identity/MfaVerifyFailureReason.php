<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Refusal returned after checking a second factor. */
enum MfaVerifyFailureReason: string
{
    /** No valid factor matched. */
    case Invalid = 'invalid';
    /** A previously used or superseded time step. */
    case Replayed = 'replayed';
}
