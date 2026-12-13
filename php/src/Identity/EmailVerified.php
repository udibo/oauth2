<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Mailbox verified by the signed-in account. */
final readonly class EmailVerified
{
    /** Describe the mailbox bound to the link. */
    public function __construct(
        /** Account whose mailbox was verified. */
        public string $userId,
        /** Address carried by the original link. */
        public ?string $email,
    ) {}
}
