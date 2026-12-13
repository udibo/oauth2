<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Verified callback values for token exchange. */
final readonly class ExternalProfileInput
{
    /** Verified callback values for token exchange. */
    public function __construct(
        /** Single-use authorization code. */
        #[\SensitiveParameter]
        public Secret $code,
        /** Callback URI used at the start of sign-in. */
        public string $redirectUri,
        /** PKCE verifier for the token request. */
        #[\SensitiveParameter]
        public ?Secret $codeVerifier = null,
        /** Expected ID token nonce. */
        #[\SensitiveParameter]
        public ?Secret $nonce = null,
        /** Issuer returned on the callback, if supplied. */
        public ?string $iss = null,
    ) {}
}
