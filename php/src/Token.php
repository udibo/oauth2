<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Access credential and its authorization bindings.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface = never
 */
final readonly class Token
{
    /**
     * Create an issuance or a projection returned by a reader.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function __construct(
        /** Access credential, empty only for digest-only refresh lookups. */
        #[\SensitiveParameter]
        public Secret $accessToken,
        /** Registered client that requested this token. */
        public ClientInterface $client,
        /** Resource owner, if any. */
        public ?UserInterface $user = null,
        /** Exclusive expiry of the access credential. */
        public ?\DateTimeImmutable $accessTokenExpiresAt = null,
        /** Scope authorized for this token. */
        public ?Scope $scope = null,
        /** Exact RFC 8707 resource. */
        public ?string $resource = null,
        /** Verified claims attached by a signed-token reader. */
        public ?\stdClass $claims = null,
        /** Authorization code used to issue this token. */
        #[\SensitiveParameter]
        public ?Secret $code = null,
        /** SHA-256 verifier digest guarding public-client replay revocation. */
        #[\SensitiveParameter]
        public ?string $codeVerifierHash = null,
        /** OIDC nonce from the authorization request. */
        public ?string $nonce = null,
        /** Event facts retained across refresh. */
        public ?AuthenticationContext $authenticationContext = null,
        /** Newest actor in the delegation chain. */
        public ?ActorClaim $actor = null,
        /** Lowercase hexadecimal SHA-256 digest of the exchanged subject credential. */
        public ?string $exchangedFrom = null,
        /** Proof key required when presenting the token. */
        public ?TokenConfirmation $confirmation = null,
    ) {}
}
