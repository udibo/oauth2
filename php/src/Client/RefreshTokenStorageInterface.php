<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** Application-owned refresh credential storage scoped to one login session. */
interface RefreshTokenStorageInterface
{
    /** Read the current refresh credential or null. */
    public function get(): ?Secret;

    /** Replace the current refresh credential. */
    public function set(#[\SensitiveParameter] Secret $value): void;

    /** Discard the current refresh credential. */
    public function clear(): void;
}
