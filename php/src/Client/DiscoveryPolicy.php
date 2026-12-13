<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Store\Database;

/** @internal Shared issuer binding and completion-relative freshness rules. */
final readonly class DiscoveryPolicy
{
    public function __construct(private ClockInterface $clock, public ?int $ttlMs)
    {
        if ($ttlMs !== null && $ttlMs < 0) {
            throw new \InvalidArgumentException('Negative discovery lifetime');
        }
    }

    public static function key(string $issuer): string
    {
        $key = rtrim($issuer, '/');
        if ($key === '') {
            throw new \InvalidArgumentException('Expected a nonempty issuer');
        }
        return $key;
    }

    public static function check(string $key, \stdClass $doc): void
    {
        if (!is_string($doc->issuer ?? null) || self::key($doc->issuer) !== $key) {
            throw new \UnexpectedValueException('Discovery issuer mismatch');
        }
    }

    public function load(string $key, \stdClass $doc): DiscoveryCacheEntry
    {
        $end = null;
        if ($this->ttlMs !== null) {
            $now = Database::ms($this->clock->now());
            $end = Database::instant(min(PHP_INT_MAX, $now + $this->ttlMs));
        }
        $entry = new DiscoveryCacheEntry($doc, $end);
        self::check($key, $entry->metadata());
        return $entry;
    }
}
