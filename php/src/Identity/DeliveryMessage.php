<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** An identity email supplied only to the application's delivery hook. */
final readonly class DeliveryMessage
{
    /** Address and purpose of a one-time link. */
    public function __construct(
        /** Action authorized by the credential. */
        public TokenPurpose $purpose,
        /** Stored destination address. */
        public string $to,
        /** Account identifier. */
        public string $subject,
        /** One-time credential for the action URL. */
        #[\SensitiveParameter]
        public Secret $token,
        /** Exclusive deadline for redemption. */
        public \DateTimeImmutable $expiresAt,
        /** Full link if a trusted base URL was configured. */
        #[\SensitiveParameter]
        public ?Secret $url = null,
        /** Public digest tied to the requesting browser. */
        public ?string $binding = null,
    ) {}
}
