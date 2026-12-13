<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Local user verification policy for both operations. */
enum PasskeyUserVerification: string
{
    /** Request user verification and report whether it occurred. */
    case Preferred = 'preferred';
    /** Refuse credentials without local user verification. */
    case Required = 'required';
}
