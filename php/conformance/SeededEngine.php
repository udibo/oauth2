<?php

declare(strict_types=1);

/** Test-only HMAC byte stream. The caller persists the counter and unused tail. */
final readonly class SeededEngine implements Random\CryptoSafeEngine
{
    public function __construct(private stdClass $state) {}

    public function generate(): string
    {
        // Randomizer discards excess output, so hand it one byte at a time.
        if ($this->state->remaining === '') {
            $this->state->remaining = hash_hmac('sha256', pack('J', $this->state->counter++), $this->state->seed->random->seed);
        }
        $byte = substr($this->state->remaining, 0, 2);
        $this->state->remaining = substr($this->state->remaining, 2);
        return hex2bin($byte);
    }
}
