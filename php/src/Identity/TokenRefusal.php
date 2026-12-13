<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Why a link is unavailable. */
enum TokenRefusal: string
{
    /** Unknown token or mismatched purpose. */
    case Invalid = 'invalid';
    /** Previously claimed link. */
    case Consumed = 'consumed';
    /** Link past its lifetime. */
    case Expired = 'expired';
}
