<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Inputs to access token generation after authorization.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface = never
 */
final readonly class AccessTokenRequest
{
    /**
     * Carry the application's own model types through issuance.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function __construct(
        /** Authorized client. */
        public ClientInterface $client,
        /** Resource owner. */
        public ?UserInterface $user = null,
        /** Granted scope, if present. */
        public ?Scope $scope = null,
        /** Facts about the user's sign-in. */
        public ?AuthenticationContext $authenticationContext = null,
        /** Wall-clock expiry of this token. */
        public ?\DateTimeImmutable $expiresAt = null,
        /** Selected RFC 8707 resource. */
        public ?string $resource = null,
        /** Proof binding or delegation. */
        public ?AccessTokenExtensions $extensions = null,
    ) {}
}
