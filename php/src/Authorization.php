<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Snapshot of scope, permissions and roles from verified claims. */
final readonly class Authorization
{
    /** @var list<string> Distinct account-wide roles. */
    public array $roles;
    /** @var list<string> Distinct permissions. */
    public array $permissions;

    /**
     * @param list<string> $roles
     * @param list<string> $permissions
     */
    public function __construct(
        /** OAuth scope from the verified grant. */
        public ?Scope $scope = null,
        array $roles = [],
        array $permissions = [],
        /** Organization active when the credential was issued. */
        public ?OrganizationContext $organization = null,
    ) {
        $this->roles = self::strings($roles);
        $this->permissions = self::strings($permissions);
    }

    /**
     * @internal Validate and detach PHP references in a list of labels.
     * @param array<array-key,mixed> $items
     * @return list<string>
     */
    public static function strings(array $items, bool $requireNonEmpty = false): array
    {
        if (!array_is_list($items)) {
            throw new \InvalidArgumentException('Expected a list of strings');
        }
        $values = [];
        foreach ($items as $item) {
            if (!is_string($item) || ($requireNonEmpty && $item === '')) {
                throw new \InvalidArgumentException('Invalid authorization label');
            }
            $values[] = $item;
        }
        return array_values(array_unique($values));
    }

    /** @return list<string> */
    private static function claim(mixed $items): array
    {
        return is_array($items) && array_is_list($items) ? array_values(array_filter($items, 'is_string')) : [];
    }

    /** Parse verified claims. A slug and organization roles require a string org_id. */
    public static function fromClaims(?\stdClass $claims, ?Scope $scope = null): self
    {
        $claims ??= new \stdClass();
        $organization = is_string($claims->org_id ?? null) ? new OrganizationContext(
            $claims->org_id,
            is_string($claims->org_slug ?? null) ? $claims->org_slug : null,
            self::claim($claims->org_roles ?? null),
        ) : null;
        return new self($scope, self::claim($claims->roles ?? null), self::claim($claims->permissions ?? null), $organization);
    }

    /** Does the granted scope contain all requested names? */
    public function hasScope(string $scope): bool
    {
        return $this->scope?->contains(new Scope($scope)) ?? false;
    }

    /** Check a permission by exact name. */
    public function can(string $permission): bool
    {
        return in_array($permission, $this->permissions, true);
    }

    /** Check an account role. */
    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    /** Check a role in the active organization. */
    public function hasOrgRole(string $role): bool
    {
        return in_array($role, $this->organization->roles ?? [], true);
    }

    /** Check organization presence or match one explicit selector. */
    public function inOrganization(?OrganizationRequirement $requirement = null): bool
    {
        return $this->organization !== null
            && ($requirement?->id === null || $requirement->id === $this->organization->id)
            && ($requirement?->slug === null || $requirement->slug === $this->organization->slug);
    }

    /** Return the first unsatisfied non-scope condition. Use ResourceServer::assertAuthorized for all checks. */
    public function unmet(RequireConditions $conditions): ?AuthorizationFailure
    {
        if ($conditions->organization !== null && !$this->inOrganization($conditions->organization)) {
            return new AuthorizationFailure('organization', $conditions->organization);
        }
        foreach ($conditions->roles as $role) {
            if (!$this->hasRole($role)) {
                return new AuthorizationFailure('role', $role);
            }
        }
        foreach ($conditions->organizationRoles as $role) {
            if (!$this->hasOrgRole($role)) {
                return new AuthorizationFailure('orgRole', $role);
            }
        }
        foreach ($conditions->permissions as $permission) {
            if (!$this->can($permission)) {
                return new AuthorizationFailure('permission', $permission);
            }
        }
        return null;
    }
}
