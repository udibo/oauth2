<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Active organization and its roles, separate from account-wide roles. */
final readonly class OrganizationContext
{
    /** @var list<string> Distinct roles in this organization. */
    public array $roles;

    /** @param list<string> $roles Roles granted only in this organization. */
    public function __construct(
        /** Stable organization identifier. */
        public string $id,
        /** Optional display slug, matched only on explicit request. */
        public ?string $slug = null,
        array $roles = [],
    ) {
        $this->roles = Authorization::strings($roles);
    }
}
