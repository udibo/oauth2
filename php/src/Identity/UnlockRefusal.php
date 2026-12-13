<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** A refused account unlock. */
enum UnlockRefusal: string
{
    /** No usable link for this account. */
    case Invalid = 'invalid';
    /** The unlock window closed. */
    case Expired = 'expired';
}
