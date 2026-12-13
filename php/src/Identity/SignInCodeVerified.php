<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Successful atomic claim of a sign-in code. */
final readonly class SignInCodeVerified
{
    /** Check any additional authentication requirements before starting a session. */
    public function __construct(
        /** ID of the account that owns the mailbox. */
        public string $userId,
    ) {}
}
