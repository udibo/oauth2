<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** Request-scoped sign-in storage. Never share a mutable browser view between requests. */
interface AuthRequestStorageFactoryInterface
{
    /** Bind an incoming login-state cookie to a fresh request view. */
    public function forRequest(#[\SensitiveParameter] string $cookie): BrowserRequestsInterface;
}
