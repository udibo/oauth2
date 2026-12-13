<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Non-secret receipt for an email code request. */
final readonly class RequestedOtp
{
    /** Identify a single delivery. */
    public function __construct(
        /** ID used to invalidate a failed delivery. */
        public string $id,
        /** Exclusive deadline. */
        public \DateTimeImmutable $expiresAt,
    ) {}
}
