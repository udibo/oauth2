<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

use Psr\Clock\ClockInterface;

/**
 * Accept requested scope and issue one-hour access and fourteen-day refresh tokens by default.
 * @implements TokenPolicyInterface<ClientInterface,UserInterface>
 */
final readonly class DefaultTokenPolicy implements TokenPolicyInterface
{
    private \DateInterval $access;
    private \DateInterval $refresh;
    private ?\DateInterval $maximum;

    /** Set token lifetimes in seconds. A null maximum leaves the family uncapped. */
    public function __construct(
        private ClockInterface $clock,
        int $accessTokenLifetimeSeconds = 3600,
        int $refreshTokenLifetimeSeconds = 1209600,
        ?int $refreshTokenMaxLifetimeSeconds = null,
    ) {
        if ($accessTokenLifetimeSeconds <= 0 || $refreshTokenLifetimeSeconds <= 0
            || ($refreshTokenMaxLifetimeSeconds !== null && $refreshTokenLifetimeSeconds > $refreshTokenMaxLifetimeSeconds)) {
            throw new \InvalidArgumentException('Invalid access, refresh or family lifetime');
        }
        try {
            $this->access = new \DateInterval("PT{$accessTokenLifetimeSeconds}S");
            $this->refresh = new \DateInterval("PT{$refreshTokenLifetimeSeconds}S");
            $this->maximum = $refreshTokenMaxLifetimeSeconds === null ? null : new \DateInterval("PT{$refreshTokenMaxLifetimeSeconds}S");
        } catch (\DateMalformedIntervalStringException $e) {
            throw new \InvalidArgumentException('Unsupported token duration', previous: $e);
        }
    }

    /** Keep the requested scope, including an absent scope. */
    public function acceptedScope(ClientInterface $client, ?UserInterface $user, ?Scope $scope = null): ScopeDecision
    {
        return ScopeDecision::Accept;
    }

    /** Compute the access expiry from the supplied clock. */
    public function accessTokenExpiresAt(ClientInterface $client, ?UserInterface $user, ?Scope $scope = null): \DateTimeImmutable
    {
        return $this->clock->now()->add($this->access);
    }

    /** Compute the refresh expiry from the supplied clock. */
    public function refreshTokenExpiresAt(ClientInterface $client, UserInterface $user, ?Scope $scope = null): \DateTimeImmutable
    {
        return $this->clock->now()->add($this->refresh);
    }

    /** Keep the same absolute cap across all generations. */
    public function refreshTokenFamilyExpiresAt(ClientInterface $client, ?UserInterface $user, \DateTimeImmutable $familyCreatedAt, ?Scope $scope = null): ?\DateTimeImmutable
    {
        return $this->maximum === null
            ? null
            : $familyCreatedAt->add($this->maximum);
    }
}
