<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, RefreshToken, UserInterface};

/**
 * Single-use refresh rotation and replay evidence.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @extends TokenStoreInterface<TClient,TUser>
 */
interface RefreshTokenStoreInterface extends TokenStoreInterface
{
    /**
     * Atomically spend the parent and save the successor. A competing loser receives null.
     * @param RefreshToken<TClient,TUser> $current
     * @param RefreshToken<TClient,TUser> $next
     * @return RefreshToken<TClient,TUser>|null
     */
    public function rotate(#[\SensitiveParameter] RefreshToken $current, #[\SensitiveParameter] RefreshToken $next): ?RefreshToken;

    /** Whether an unexpired and unspent credential remains in the family. */
    public function hasLiveRefreshToken(string $familyId): bool;

    /**
     * Consult the stored rotation time using the injected clock.
     * @param RefreshToken<TClient,TUser> $tombstone
     */
    public function isWithinReplayGrace(#[\SensitiveParameter] RefreshToken $tombstone, float $graceSeconds): bool;
}
