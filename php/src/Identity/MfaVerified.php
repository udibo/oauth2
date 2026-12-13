<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Second factor accepted and atomically recorded. */
final readonly class MfaVerified
{
    /** Describe the verified method. */
    public function __construct(
        /** Method that succeeded. */
        public MfaMethod $method,
        /** Recovery codes remaining when a recovery code was used. */
        public ?int $remainingRecoveryCodes = null,
    ) {}
}
