<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** First failed condition after the resource server has checked scope. */
final readonly class AuthorizationFailure
{
    /** @internal Produced by Authorization::unmet(). */
    public function __construct(
        /** One of organization, role, orgRole or permission. */
        public string $kind,
        /** Required organization or exact role or permission. */
        public OrganizationRequirement|string $required,
    ) {
        if (!in_array($kind, ['organization', 'role', 'orgRole', 'permission'], true)
            || ($kind === 'organization') !== ($required instanceof OrganizationRequirement)) {
            throw new \InvalidArgumentException('Invalid authorization failure');
        }
    }

    /** Render the protocol description for an insufficient permissions response. */
    public function description(): string
    {
        $label = match ($this->kind) {
            'organization' => 'requires organization',
            'role' => 'requires role',
            'orgRole' => 'requires organization role',
            default => 'requires permission',
        };
        return $label . ': ' . ($this->required instanceof OrganizationRequirement ? $this->required->description() : $this->required);
    }
}
