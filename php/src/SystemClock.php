<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

use Psr\Clock\ClockInterface;

/** Stateless PSR-20 clock for applications without an existing clock service. */
final class SystemClock implements ClockInterface
{
    /** Read the current UTC instant on each call. */
    public function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
    }
}
