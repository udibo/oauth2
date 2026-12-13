<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Single-session token set storage. Never share an instance between users. */
final class MemoryTokenStorage implements TokenStorageInterface
{
    private ?TokenBundle $value = null;

    /** Read the current token set or null. */
    public function get(): ?TokenBundle
    {
        return $this->value;
    }

    /** Replace the current token set. */
    public function set(#[\SensitiveParameter] TokenBundle $value): void
    {
        $this->value = $value;
    }

    /** Discard the current token set. */
    public function clear(): void
    {
        $this->value = null;
    }
}
