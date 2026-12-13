<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Sign-in code passed only to the application's delivery callback. */
final readonly class CodeDeliveryMessage
{
    /** Deliver the digits to the stored address. */
    public function __construct(
        /** Stored mailbox. */
        public string $to,
        /** Account ID. */
        public string $subject,
        /** One-time digits including leading zeros. */
        #[\SensitiveParameter]
        public Secret $code,
        /** Exclusive deadline. */
        public \DateTimeImmutable $expiresAt,
    ) {}
}
