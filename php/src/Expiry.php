<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Inclusive expiry boundaries from spec/expiry.yaml. */
final class Expiry
{
    /** Check a JWT NumericDate against the whole-second wall clock. */
    public static function jwt(mixed $exp, int $nowSeconds, bool $required = true, int $skewSeconds = 0): bool
    {
        if ($exp === Absent::Value) {
            return $required;
        }
        return (!is_int($exp) && !is_float($exp)) || !is_finite($exp + $skewSeconds) || $nowSeconds >= $exp + $skewSeconds;
    }

    /** Check a stored expiration at millisecond precision. */
    public static function stored(?\DateTimeImmutable $expiresAt, \DateTimeImmutable $now, int $skewSeconds = 0): bool
    {
        if ($expiresAt === null) {
            return false;
        }
        return self::milliseconds($now) >= self::milliseconds($expiresAt) + 1000 * $skewSeconds;
    }

    private static function milliseconds(\DateTimeImmutable $time): int
    {
        return $time->getTimestamp() * 1000 + (int) $time->format('v');
    }
}
