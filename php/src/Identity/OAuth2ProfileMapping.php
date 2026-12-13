<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Provider attributes after application mapping. */
final readonly class OAuth2ProfileMapping
{
    /** Provider attributes after application mapping. */
    public function __construct(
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
    ) {}
}
