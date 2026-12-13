<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Udibo\OAuth2\{ClientInterface,Token,UserInterface};

/**
 * Verified token and a snapshot of its authorization claims.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
final readonly class AuthenticatedContext
{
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
        $claims = $token->claims ?? new \stdClass();
        $this->roles = self::strings($claims->roles ?? null);
        $this->permissions = self::strings($claims->permissions ?? null);
        $this->organizationId = is_string($claims->org_id ?? null) ? $claims->org_id : null;
        $this->organizationRoles = $this->organizationId === null ? [] : self::strings($claims->org_roles ?? null);
    }

    /** @return list<string> */
    private static function strings(mixed $items): array
    {
        return is_array($items) ? array_values(array_unique(array_filter($items, 'is_string'))) : [];
    }

    /** Check an exact role on this verified token. */
    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    /** Check an exact permission on this verified token. */
    public function hasPermission(string $permission): bool
    {
        return in_array($permission, $this->permissions, true);
    }
}
