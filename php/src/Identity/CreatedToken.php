<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** A new link credential for delivery to its intended recipient. */
final readonly class CreatedToken
{
    /** Return the plaintext only at issuance. */
    public function __construct(
        /** One-use credential. */
        #[\SensitiveParameter]
        public Secret $token,
        /** Exclusive deadline. */
        public \DateTimeImmutable $expiresAt,
    ) {}
}
