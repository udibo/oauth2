<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal Store no plaintext ceremony identifier. */
final class CeremonySlot
{
    public static function of(#[\SensitiveParameter] string $ceremonyId): string
    {
        if ($ceremonyId === '' || $ceremonyId === Secret::PLACEHOLDER) {
            throw new \InvalidArgumentException('Missing ceremony identifier');
        }
        return hash('sha256', $ceremonyId);
    }
}
