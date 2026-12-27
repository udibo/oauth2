<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Access token paired with a refresh credential and its rotation lineage.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface = never
 */
final readonly class RefreshToken
{
    /** @param Token<TClient,TUser> $token Access authorization and bindings. */
    public function __construct(
        /** Access token belonging to this pair. */
        #[\SensitiveParameter]
        public Token $token,
        /** Refresh credential. */
        #[\SensitiveParameter]
        public Secret $refreshToken,
        /** Exclusive refresh expiry. */
        public ?\DateTimeImmutable $refreshTokenExpiresAt = null,
        /** Stable identifier shared across rotations. */
        public ?string $familyId = null,
        /** Anchor for the absolute lifetime cap. */
        public ?\DateTimeImmutable $familyCreatedAt = null,
        /** Store-assigned time of a successful rotation, absent for other revocations. */
        public ?\DateTimeImmutable $rotatedAt = null,
        /** Original refresh grant when different from the access scope. */
        public ?Scope $refreshScope = null,
    ) {}
}
