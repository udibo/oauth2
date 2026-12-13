<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Clock\ClockInterface;

/** A PSR-20 clock that only advances when directed by a test. */
final class ManualClock implements ClockInterface
{
    /** Start at a specific instant. */
    public function __construct(private \DateTimeImmutable $instant) {}

    /** Return the current test instant. */
    public function now(): \DateTimeImmutable
    {
        return $this->instant;
    }

    /** Replace the wall time. */
    public function set(\DateTimeImmutable $instant): void
    {
        $this->instant = $instant;
    }

    /** Move forward by a positive number of seconds. */
    public function advance(int $seconds): void
    {
        if ($seconds <= 0) {
            throw new \InvalidArgumentException('Expected positive seconds');
        }
        $this->instant = $this->instant->add(new \DateInterval("PT{$seconds}S"));
    }
}
