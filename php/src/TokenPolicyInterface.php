<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Scope and lifetime decisions made before token issuance.
 * @template-contravariant TClient of ClientInterface
 * @template-contravariant TUser of UserInterface
 */
interface TokenPolicyInterface
{
    /**
     * Accept, refuse, or supply a concrete scope.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function acceptedScope(ClientInterface $client, ?UserInterface $user, ?Scope $scope = null): ScopeDecision|Scope;

    /**
     * Absolute access expiry, or null for none.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function accessTokenExpiresAt(ClientInterface $client, ?UserInterface $user, ?Scope $scope = null): ?\DateTimeImmutable;

    /**
     * Absolute refresh expiry, or null for none.
     * @param TClient $client
     * @param TUser $user
     */
    public function refreshTokenExpiresAt(ClientInterface $client, UserInterface $user, ?Scope $scope = null): ?\DateTimeImmutable;

    /**
     * Absolute family limit measured from first issuance.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function refreshTokenFamilyExpiresAt(ClientInterface $client, ?UserInterface $user, \DateTimeImmutable $familyCreatedAt, ?Scope $scope = null): ?\DateTimeImmutable;
}
