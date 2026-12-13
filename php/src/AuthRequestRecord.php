<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** A pending client sign-in, keyed by the authorization request's state. */
final readonly class AuthRequestRecord
{
    /** Record the parameters needed to validate the callback. */
    public function __construct(
        /** PKCE proof to send with the code. */
        #[\SensitiveParameter]
        public Secret $codeVerifier,
        /** Instant the request started. */
        public \DateTimeImmutable $createdAt,
        /** Application destination following a successful sign-in. */
        public ?string $returnTo = null,
        /** Requested scope, preserving the original string. */
        public ?string $scope = null,
        /** Absent for a legacy record, null for an omitted request parameter, otherwise seconds. */
        public Absent|int|null $maxAge = Absent::Value,
        /** Check the requested scope at callback unless explicitly false. */
        public bool $scopeForwarded = true,
        /** Session to retire after a successful sign-in. */
        #[\SensitiveParameter]
        public ?Secret $replacesSession = null,
    ) {
        if (is_int($maxAge) && ($maxAge < 0 || $maxAge > 9007199254740991)) {
            throw new \InvalidArgumentException('Invalid max_age');
        }
    }
}
