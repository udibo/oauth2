<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bridge;

use Symfony\Component\HttpFoundation\Cookie;

/** @internal Use the same SameSite spelling as the PSR-15 response. */
final class OAuthCookie extends Cookie
{
    public function __toString(): string
    {
        return strtr(parent::__toString(), [
            '; samesite=lax' => '; SameSite=Lax',
            '; samesite=strict' => '; SameSite=Strict',
            '; samesite=none' => '; SameSite=None',
        ]);
    }
}
