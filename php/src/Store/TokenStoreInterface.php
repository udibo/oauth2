<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, RefreshToken, Token, TokenTypeHint, UserInterface};

/**
 * Atomic token persistence and revocation.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @extends TokenReaderInterface<TClient,TUser>
 */
interface TokenStoreInterface extends TokenReaderInterface
{
    /**
     * Persist an access-only token.
     * @param Token<TClient,TUser> $token
     * @return Token<TClient,TUser>
     */
    public function save(#[\SensitiveParameter] Token $token): Token;

    /**
     * Persist a pair together.
     * @param RefreshToken<TClient,TUser> $token
     * @return RefreshToken<TClient,TUser>
     */
    public function saveRefreshToken(#[\SensitiveParameter] RefreshToken $token): RefreshToken;

    /** @return RefreshToken<TClient,TUser>|null A stored refresh credential, excluding tombstones. */
    public function getRefreshToken(#[\SensitiveParameter] string $refreshToken): ?RefreshToken;

    /** @return RefreshToken<TClient,TUser>|null Tombstone for replay detection. */
    public function getRevokedRefreshToken(#[\SensitiveParameter] string $refreshToken): ?RefreshToken;

    /** Return true only to the caller that removed the live credential. */
    public function revoke(#[\SensitiveParameter] string $value, TokenTypeHint $tokenType): bool;

    /** Permanently block a family and revoke every live generation. */
    public function revokeFamily(string $familyId): bool;

    /** Revoke a subject's tokens and prevent previously issued families from returning. */
    public function revokeByUser(string $userId): bool;
}
