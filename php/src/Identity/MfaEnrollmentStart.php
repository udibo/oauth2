<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Secret material to show once to the authenticated user. */
final readonly class MfaEnrollmentStart
{
    /** Present either the manual key or a QR code of the URI. */
    public function __construct(
        /** Unpadded Base32 secret. */
        #[\SensitiveParameter]
        public Secret $base32,
        /** Authenticator provisioning URI. */
        #[\SensitiveParameter]
        public Secret $otpauthUri,
    ) {}
}
