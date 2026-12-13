<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Symfony\Component\Security\Core\User\UserInterface;

/** @internal Security principal with no token material or application roles. */
final readonly class ResourcePrincipal implements UserInterface
{
    /** @param non-empty-string $identifier */
    public function __construct(private string $identifier) {}

    public function getUserIdentifier(): string
    {
        return $this->identifier;
    }

    public function getRoles(): array
    {
        return ['ROLE_OAUTH2'];
    }

    /** Required by Symfony 6.4 and 7.4. */
    public function eraseCredentials(): void {}
}
