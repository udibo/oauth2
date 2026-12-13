<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\SystemClock;

/** Grant-level defaults. Client registration and delegation may further restrict refresh issuance. */
final readonly class GrantSettings
{
    /** Construct standalone grant settings or resolve them through ServerServices::grantSettings. */
    public function __construct(
        /** Whether this grant may issue a refresh credential. */
        public bool $allowRefreshToken = false,
        /** Clock shared with the issuing services. */
        public ClockInterface $clock = new SystemClock(),
    ) {}
}
