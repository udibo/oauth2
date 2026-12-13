<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Values for constructing the authorization redirect. */
final readonly class ExternalAuthorizationUrlInput
{
    /** @param list<string> $scopes */
    public function __construct(
        /** Exact callback URI. */
        public string $redirectUri,
        /** Unpredictable callback binding. */
        #[\SensitiveParameter]
        public Secret $state,
        /** @var list<string> Scope names. */
        public array $scopes,
        /** PKCE verifier for the token request. */
        #[\SensitiveParameter]
        public ?Secret $codeVerifier = null,
        /** Expected ID token nonce. */
        #[\SensitiveParameter]
        public ?Secret $nonce = null,
        /** Optional provider interaction hint. */
        public ?string $prompt = null,
    ) {}
}
