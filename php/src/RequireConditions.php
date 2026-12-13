<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Conditions a protected operation requires together. */
final readonly class RequireConditions
{
    /** @var list<string> Required account roles. */
    public array $roles;
    /** @var list<string> Required roles in the active organization. */
    public array $organizationRoles;
    /** @var list<string> Required permissions. */
    public array $permissions;

    /**
     * @param list<string> $roles
     * @param list<string> $organizationRoles
     * @param list<string> $permissions
     */
    public function __construct(
        /** Required OAuth scope, evaluated with the resource server's policy. */
        public ?Scope $scope = null,
        /** Active organization selector. */
        public ?OrganizationRequirement $organization = null,
        array $roles = [],
        array $organizationRoles = [],
        array $permissions = [],
    ) {
        $this->roles = Authorization::strings($roles, true);
        $this->organizationRoles = Authorization::strings($organizationRoles, true);
        $this->permissions = Authorization::strings($permissions, true);
    }
}
