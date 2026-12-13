<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** @internal Per-verifier admission control in one PHP worker. */
final class LegacyVerificationLimit
{
    private int $active = 0;
    public function __construct(private readonly int $maxConcurrent)
    {
        if ($maxConcurrent < 1) {
            throw new \InvalidArgumentException('Expected a positive concurrency limit');
        }
    }
    /** @param \Closure():bool $check */
    public function run(#[\SensitiveParameter] \Closure $check): bool
    {
        if ($this->active >= $this->maxConcurrent) {
            throw new PasswordNotCheckedException('Imported password verification busy');
        }
        ++$this->active;
        try {
            return $check();
        } finally {
            --$this->active;
        }
    }
}
