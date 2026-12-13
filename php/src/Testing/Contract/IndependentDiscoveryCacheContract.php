<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;

/**
 * Verify overlapping misses when loaders run independently.
 * @phpstan-require-extends TestCase
 */
trait IndependentDiscoveryCacheContract
{
    use DiscoveryCacheContract;

    /** [contract:discovery-cache/loads-not-coalesced-overlapping-callers] */
    public function testDiscoveryIndependent(): void
    {
        $cache = $this->discoveryCache();
        $issuer = 'https://contract.example';
        $owner = new \Fiber(fn() => $cache->resolve($issuer, function (): \stdClass {
            \Fiber::suspend();
            return $this->discoveryDocument();
        }));
        $owner->start();
        $other = $this->discoveryDocument();
        $other->token_endpoint = "$issuer/second";
        $second = $cache->resolve($issuer, static fn(): \stdClass => $other);
        self::assertEquals($other, $second->metadata());
        $owner->resume();
        $entry = $owner->getReturn();
        self::assertInstanceOf(\Udibo\OAuth2\Client\DiscoveryCacheEntry::class, $entry);
        self::assertEquals($this->discoveryDocument(), $entry->metadata());
    }
}
