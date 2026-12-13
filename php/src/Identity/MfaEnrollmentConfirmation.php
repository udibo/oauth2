<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** The newly confirmed enrollment's recovery set. */
final readonly class MfaEnrollmentConfirmation
{
    /** @param list<Secret> $recoveryCodes Display once after confirmation. */
    public function __construct(
        /** One-time recovery credentials. */
        #[\SensitiveParameter]
        public array $recoveryCodes,
    ) {}
}
