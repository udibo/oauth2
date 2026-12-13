<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{AuthorizationCode, ClientInterface, Scope, Secret, UserInterface};

/**
 * Issuance and single-use authorization code storage.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
interface AuthorizationCodeServiceInterface
{
    /**
     * Mint a new code.
     * @param TClient $client
     * @param TUser $user
     */
    public function generateCode(ClientInterface $client, UserInterface $user, ?Scope $scope = null): Secret;

    /**
     * Calculate the exclusive expiry for the grant.
     * @param TClient $client
     * @param TUser $user
     */
    public function expiresAt(ClientInterface $client, UserInterface $user, ?Scope $scope = null): \DateTimeImmutable;

    /** @return AuthorizationCode<TClient,TUser>|null Stored grant. The caller checks expiry. */
    public function get(#[\SensitiveParameter] string $code): ?AuthorizationCode;

    /**
     * Save an authorization.
     * @param AuthorizationCode<TClient,TUser> $authorizationCode
     * @return AuthorizationCode<TClient,TUser>
     */
    public function save(#[\SensitiveParameter] AuthorizationCode $authorizationCode): AuthorizationCode;

    /** Claim the code once, returning false if another worker already claimed it. */
    public function revoke(#[\SensitiveParameter] string $code): bool;
}
