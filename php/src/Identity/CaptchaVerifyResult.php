<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Provider verdict before applying the application outage policy. */
final readonly class CaptchaVerifyResult
{
    /** Represent a definitive response. Throw for transport failures. */
    public function __construct(
        /** Whether the challenge was solved. */
        public bool $success,
        /** Optional provider-specific score. */
        public ?float $score = null,
    ) {}
}
