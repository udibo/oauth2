<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** TOTP settings shared by provisioning and verification. */
final readonly class MfaTotpOptions
{
    /** Configure the authenticator and permitted clock skew. */
    public function __construct(
        /** Number of decimal digits in a code. */
        public int $digits = 6,
        /** Length of a moving time step. */
        public int $periodSeconds = 30,
        /** RFC 6238 digest name. */
        public string $algorithm = 'SHA-1',
        /** Number of steps accepted on either side of the current step. */
        public int $windows = 1,
    ) {
        if ($digits < 1 || $periodSeconds < 1 || $windows < 0 || !in_array($algorithm, ['SHA-1','SHA-256','SHA-512'], true)) {
            throw new \InvalidArgumentException('Invalid TOTP settings');
        }
    }
}
