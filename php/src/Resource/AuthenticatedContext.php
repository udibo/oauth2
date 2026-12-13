<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Udibo\OAuth2\{Authorization,ClientInterface,Token,UserInterface};

/**
 * Verified token and a snapshot of its authorization claims.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
final readonly class AuthenticatedContext
{
    /** Authorization snapshot for this verified credential. */
    public Authorization $authorization;
    /** @var list<string> Application roles. */
    public array $roles;
    /** @var list<string> Application permissions. */
    public array $permissions;
    /** Active organization, if supplied. */
    public ?string $organizationId;
    /** @var list<string> Roles in the active organization. */
    public array $organizationRoles;

    /** @param Token<TClient,TUser> $token Verified credential from the configured reader. */
    public function __construct(
        /** Authenticated principal, scope, actor and credential metadata. */
        public Token $token,
    ) {
        $this->authorization = Authorization::fromClaims($token->claims, $token->scope);
        $this->roles = $this->authorization->roles;
        $this->permissions = $this->authorization->permissions;
        $this->organizationId = $this->authorization->organization?->id;
        $this->organizationRoles = $this->authorization->organization->roles ?? [];
    }

    /** Check an exact role on this verified token. */
    public function hasRole(string $role): bool
    {
        return $this->authorization->hasRole($role);
    }

    /** Check an exact permission on this verified token. */
    public function hasPermission(string $permission): bool
    {
        return $this->authorization->can($permission);
    }
}
