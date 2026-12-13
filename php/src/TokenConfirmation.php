<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** RFC 9449 proof binding. */
final readonly class TokenConfirmation
{
    /** Bind the token to the proof key's thumbprint. */
    public function __construct(
        /** Base64url SHA-256 JWK thumbprint. */
        public string $jkt,
    ) {
        if ($jkt === '') {
            throw new \InvalidArgumentException('Missing proof key thumbprint');
        }
    }
}
