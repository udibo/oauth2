<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Optional hints for a challenge provider. */
final readonly class CaptchaVerifyContext
{
    /** Attach only data established by the application. */
    public function __construct(
        /** Client address from a trusted source. */
        public ?string $ip = null,
        /** Operation protected by this challenge. */
        public ?string $action = null,
    ) {}
}
