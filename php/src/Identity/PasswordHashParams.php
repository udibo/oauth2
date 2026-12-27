<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Hashing parameters retained for verification and rehash decisions. */
final readonly class PasswordHashParams
{
    /** Describe the algorithm and its work factor. */
    public function __construct(
        /** Algorithm name, for example pbkdf2-sha256. */
        public string $algorithm,
        /** Work factor used to derive this credential. */
        public int $iterations,
        /** Exact algorithm-specific settings for storage and conditional replacement. */
        public ?string $settings = null,
    ) {}
}
