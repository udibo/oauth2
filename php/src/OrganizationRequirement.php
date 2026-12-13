<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Match any active organization, a specific ID, or an explicit slug. */
final readonly class OrganizationRequirement
{
    private function __construct(
        /** Match only the stable ID. */
        public ?string $id,
        /** Match only the slug. */
        public ?string $slug,
    ) {}

    /** Require an active organization with any identifier. */
    public static function any(): self
    {
        return new self(null, null);
    }

    /** Match the stable identifier exactly, even when a slug has the same text. */
    public static function byId(string $id): self
    {
        return new self($id, null);
    }

    /** Match a slug explicitly. */
    public static function bySlug(string $slug): self
    {
        return new self(null, $slug);
    }

    /** Describe the failed condition in a permission refusal. */
    public function description(): string
    {
        return $this->id ?? ($this->slug === null ? 'an active organization' : 'slug ' . $this->slug);
    }
}
