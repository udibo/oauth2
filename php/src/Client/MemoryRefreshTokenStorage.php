<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** Single-session refresh credential storage. Never share an instance between users. */
final class MemoryRefreshTokenStorage implements RefreshTokenStorageInterface
{
    private ?Secret $value = null;

    /** Read the current refresh credential or null. */
    public function get(): ?Secret
    {
        return $this->value;
    }

    /** Replace the current refresh credential. */
    public function set(#[\SensitiveParameter] Secret $value): void
    {
        $this->value = $value;
    }

    /** Discard the current refresh credential. */
    public function clear(): void
    {
        $this->value = null;
    }
}
