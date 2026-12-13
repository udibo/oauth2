<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal A null digest identifies a public client. */
final class ClientCredential
{
    public static function digest(#[\SensitiveParameter] ?Secret $secret): ?string
    {
        if ($secret === null) {
            return null;
        }
        if ($secret->expose() === '') {
            throw new \InvalidArgumentException('An issued client secret cannot be empty');
        }
        return hash('sha256', $secret->expose());
    }

    public static function accepts(#[\SensitiveParameter] ?string $digest, #[\SensitiveParameter] ?string $secret): bool
    {
        if ($secret === null || $secret === '') {
            return $digest === null;
        }
        return $digest !== null && $secret !== Secret::PLACEHOLDER && hash_equals($digest, hash('sha256', $secret));
    }
}
