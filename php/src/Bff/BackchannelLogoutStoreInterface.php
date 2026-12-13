<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\LogoutTokenSubject;

/** Server-side store that supports OpenID Provider logout. */
interface BackchannelLogoutStoreInterface extends SessionStoreInterface
{
    /** End matching sessions in this issuer and client scope and return the count. */
    public function destroyByLogout(#[\SensitiveParameter] LogoutTokenSubject $subject): int;
}
