<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Client\DiscoveryCacheInterface;

/**
 * Basic load and failure semantics shared by both cache modes.
 * @phpstan-require-extends TestCase
 */
trait DiscoveryCacheContract
{
    /** Return a fresh cache with a positive document lifetime. */
    abstract protected function discoveryCache(): DiscoveryCacheInterface;

    private function discoveryDocument(): \stdClass
    {
        $issuer = 'https://contract.example';
        return (object) ['issuer' => $issuer, 'authorization_endpoint' => "$issuer/authorize", 'token_endpoint' => "$issuer/token"];
    }

    /** [contract:discovery-cache/serves-fresh-entry-without-loading] */
    public function testDiscoveryFresh(): void
    {
        $cache = $this->discoveryCache();
        $calls = 0;
        $load = function () use (&$calls): \stdClass {
            ++$calls;
            return $this->discoveryDocument();
        };
        $first = $cache->resolve('https://contract.example', $load);
        $second = $cache->resolve('https://contract.example', $load);
        self::assertSame(1, $calls);
        self::assertEquals($this->discoveryDocument(), $first->metadata());
        self::assertEquals($this->discoveryDocument(), $second->metadata());
    }

    /** [contract:discovery-cache/does-not-keep-failed-load] */
    public function testDiscoveryFailure(): void
    {
        $cache = $this->discoveryCache();
        $calls = 0;
        $load = function () use (&$calls): \stdClass {
            if (++$calls === 1) {
                throw new \RuntimeException('first load failed');
            }
            return $this->discoveryDocument();
        };
        try {
            $cache->resolve('https://contract.example', $load);
            self::fail('A failed load must propagate');
        } catch (\RuntimeException $error) {
            self::assertSame('first load failed', $error->getMessage());
        }
        self::assertEquals($this->discoveryDocument(), $cache->resolve('https://contract.example', $load)->metadata());
        self::assertSame(2, $calls);
    }
}
