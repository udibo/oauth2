<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Store\AuthRequestStorageInterface;
use Udibo\OAuth2\Secret;

/** Per-request sign-in storage with a browser binding. */
interface BrowserRequestsInterface extends AuthRequestStorageInterface
{
    /** Return the new login-state cookie or null to clear it. */
    public function cookie(): ?Secret;
}
