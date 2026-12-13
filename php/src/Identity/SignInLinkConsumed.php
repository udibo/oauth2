<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Identity established by redeeming a link. Apply MFA before issuing a session. */
final readonly class SignInLinkConsumed
{
    /** Bind the result to the email on the claimed record. */
    public function __construct(
        /** Stable account ID. */
        public string $userId,
        /** Bound address when issued with one. */
        public ?string $email,
    ) {}
}
