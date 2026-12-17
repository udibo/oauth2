<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** @internal Holds issuer key sets in process when no shared cache is configured. */
final class IdTokenKeyMemo
{
    private const LIMIT = 32;

    /** @var array<string,string> */
    private array $entries = [];

    public function get(string $slot): ?string
    {
        return $this->entries[$slot] ?? null;
    }

    public function set(string $slot, string $snapshot): void
    {
        unset($this->entries[$slot]);
        if (count($this->entries) >= self::LIMIT) {
            array_shift($this->entries);
        }
        $this->entries[$slot] = $snapshot;
    }
}
