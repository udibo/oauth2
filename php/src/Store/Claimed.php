<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** No token was issued because the presented code was unavailable. */
enum Claimed
{
    /** The code was absent or already spent. */
    case AlreadyUsed;
}
