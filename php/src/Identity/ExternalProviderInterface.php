<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Extension point for OAuth and OpenID Connect sign-in providers. */
interface ExternalProviderInterface
{
    /** Stable identifier for this provider configuration. */
    public function id(): string;
    /** Label shown on the sign-in button. */
    public function displayName(): string;
    /** @return list<string> Scopes used when the application does not override them. */
    public function defaultScopes(): array;
    /** Whether to generate and send a PKCE challenge. */
    public function usesPkce(): bool;
    /** Whether to bind an ID token to a nonce. */
    public function usesNonce(): bool;
    /** Build the outgoing redirect containing the browser binding. */
    public function buildAuthorizationUrl(#[\SensitiveParameter] ExternalAuthorizationUrlInput $request): Secret;
    /** Redeem a checked callback and map the upstream identity. */
    public function fetchProfile(#[\SensitiveParameter] ExternalProfileInput $callback): ExternalProfile;
}
