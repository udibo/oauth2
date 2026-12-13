<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Application-owned token set storage scoped to one login session. */
interface TokenStorageInterface
{
    /** Read the current token set or null. */
    public function get(): ?TokenBundle;

    /** Replace the current token set. */
    public function set(#[\SensitiveParameter] TokenBundle $value): void;

    /** Discard the current token set. */
    public function clear(): void;
}
