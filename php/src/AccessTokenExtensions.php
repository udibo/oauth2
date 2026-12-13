<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Additional claims a signed token generator must emit. */
final readonly class AccessTokenExtensions
{
    /** Carry delegation and sender constraints together. */
    public function __construct(
        /** RFC 8693 act claim. */
        public ?ActorClaim $actor = null,
        /** RFC 9449 cnf claim. */
        public ?TokenConfirmation $confirmation = null,
    ) {}

    /** Carry a verified proof binding into issuance, retaining a delegation chain when present. */
    public static function fromBinding(?TokenConfirmation $confirmation, ?ActorClaim $actor = null): ?self
    {
        return $confirmation === null && $actor === null ? null : new self($actor, $confirmation);
    }
}
