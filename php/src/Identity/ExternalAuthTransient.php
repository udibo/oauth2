<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Inputs bound to the initiating browser. */
final readonly class ExternalAuthTransient
{
    /** Inputs bound to the initiating browser. */
    public function __construct(
        /** Expected callback state. */
        #[\SensitiveParameter]
        public Secret $state,
        /** Provider that initiated the request. */
        public string $provider,
        /** Exact callback URI. */
        public string $redirectUri,
        /** Start time. */
        public \DateTimeImmutable $createdAt,
        /** PKCE verifier for the token request. */
        #[\SensitiveParameter]
        public ?Secret $codeVerifier = null,
        /** Expected ID token nonce. */
        #[\SensitiveParameter]
        public ?Secret $nonce = null,
    ) {}
}
