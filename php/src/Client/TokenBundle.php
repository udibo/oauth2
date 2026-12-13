<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** Client token set with an absolute expiration and verified identity binding. */
final readonly class TokenBundle
{
    /** Keep credentials redacted until an explicit transport or storage boundary. */
    public function __construct(
        /** Access credential. */
        #[\SensitiveParameter]
        public Secret $accessToken,
        /** Authentication scheme for protected requests. */
        public string $tokenType,
        /** Access credential expiry, if provided. */
        public ?\DateTimeImmutable $accessTokenExpiresAt = null,
        /** Granted scope, if present. */
        public ?string $scope = null,
        /** Current refresh credential, retained when a refresh omits a replacement. */
        #[\SensitiveParameter]
        public ?Secret $refreshToken = null,
        /** Verified ID token, if returned. */
        #[\SensitiveParameter]
        public ?Secret $idToken = null,
        /** Verified issuer subject used to bind a refresh. */
        public ?string $subject = null,
        /** Verified provider session at sign-in, retained across refresh. */
        #[\SensitiveParameter]
        public ?Secret $providerSession = null,
    ) {
        if ($accessToken->expose() === '' || !in_array($tokenType, ['Bearer','DPoP'], true)
            || $refreshToken?->expose() === '' || $idToken?->expose() === '' || $providerSession?->expose() === '') {
            throw new \InvalidArgumentException('Invalid client credential');
        }
    }
}
