<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal Shared pruning policy and opaque lookup keys. */
final readonly class AuthRequestLimits
{
    public function __construct(public ?int $ttlMs, public ?int $maxEntries)
    {
        if (($maxEntries !== null && $maxEntries < 1) || ($ttlMs !== null && $ttlMs < 0)) {
            throw new \InvalidArgumentException('Invalid pending request limits');
        }
    }

    public static function slot(#[\SensitiveParameter] string $state): ?string
    {
        return $state === '' || $state === Secret::PLACEHOLDER ? null : hash('sha256', $state);
    }
}
