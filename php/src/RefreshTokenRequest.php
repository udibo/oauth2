<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Inputs to refresh token generation after authorization.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
final readonly class RefreshTokenRequest
{
    /**
     * Carry the application's own model types through issuance.
     * @param TClient $client
     * @param TUser $user
     */
    public function __construct(
        /** Authorized client. */
        public ClientInterface $client,
        /** Resource owner. */
        public UserInterface $user,
        /** Granted scope, if present. */
        public ?Scope $scope = null,
    ) {}
}
