<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Short-lived authorization with the bindings established before the redirect.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
final readonly class AuthorizationCode
{
    /**
     * Bind the opaque credential to a client and resource owner.
     * @param TClient $client
     * @param TUser $user
     */
    public function __construct(
        /** Credential delivered to the client. */
        #[\SensitiveParameter]
        public Secret $code,
        /** Exclusive expiry. */
        public \DateTimeImmutable $expiresAt,
        /** Client that requested authorization. */
        public ClientInterface $client,
        /** Authenticated resource owner. */
        public UserInterface $user,
        /** Granted scope. */
        public ?Scope $scope = null,
        /** Exact redirect URI used at authorization. */
        public ?string $redirectUri = null,
        /** PKCE challenge. */
        public ?string $challenge = null,
        /** PKCE transformation requested. */
        public ?string $challengeMethod = null,
        /** OIDC nonce to include in the ID token. */
        public ?string $nonce = null,
        /** Authentication facts for this authorization. */
        public ?AuthenticationContext $authenticationContext = null,
        /** Exact resource indicator. */
        public ?string $resource = null,
        /** Delegation chain to preserve during exchange. */
        public ?ActorClaim $actor = null,
        /** Optional SHA-256 JWK thumbprint (RFC 9449 section 10). */
        public ?string $dpopJkt = null,
    ) {}
}
