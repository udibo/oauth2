<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Identify an account by the pair of provider and subject. */
final readonly class ExternalProfile
{
    /** Identify an account by the pair of provider and subject. */
    public function __construct(
        /** Provider configuration identifier. */
        public string $provider,
        /** Stable identifier at the provider. */
        public string $subject,
        /** Whether this provider explicitly verified this address. */
        public bool $emailVerified = false,
        /** Provider email address. */
        public ?string $email = null,
        /** Display name. */
        public ?string $name = null,
        /** Given name. */
        public ?string $givenName = null,
        /** Family name. */
        public ?string $familyName = null,
        /** Avatar URL. */
        public ?string $picture = null,
        /** Additional provider claims, excluding token responses. */
        public \stdClass $raw = new \stdClass(),
    ) {}
}
