<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\Client\PsrDiscoveryCache;
use Udibo\OAuth2\Testing\ManualClock;

final class PsrDiscoveryTest extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\IndependentDiscoveryCacheContract;

    private array $items = [];
    private ManualClock $clock;
    private CacheInterface $cache;

    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@123'));
        $this->cache = $this->createStub(CacheInterface::class);
        $this->cache->method('get')->willReturnCallback(fn($key) => $this->items[$key] ?? null);
        $this->cache->method('set')->willReturnCallback(function ($key, $value, $ttl) {
            $this->items[$key] = $value;
            return true;
        });
    }

    protected function discoveryCache(): PsrDiscoveryCache
    {
        return new PsrDiscoveryCache($this->cache, $this->clock, 'test', 501);
    }

    public function testDiscoveryDeadlineAcrossHandles(): void
    {
        $first = $this->discoveryCache()->resolve('a', fn() => (object) ['issuer' => 'a']);
        self::assertEquals(new DateTimeImmutable('@123.501'), $first->expiresAt);
        $this->clock->advance(1);
        $this->discoveryCache()->resolve('a', fn() => (object) ['issuer' => 'a']);
        $entry = $this->discoveryCache()->resolve('a', fn() => self::fail('unexpected refresh'));
        self::assertEquals(new DateTimeImmutable('@124.501'), $entry->expiresAt);
        $this->items[array_key_first($this->items)] = '[]';
        $this->expectException(UnexpectedValueException::class);
        $this->discoveryCache()->resolve('a', fn() => new stdClass());
    }

    public function testDiscoveryUnbounded(): void
    {
        $cache = new PsrDiscoveryCache($this->cache, $this->clock, 'test', null);
        $cache->resolve('a', fn() => (object) ['issuer' => 'a']);
        self::assertNull($cache->resolve('a', fn() => self::fail('unexpected refresh'))->expiresAt);
        $this->expectException(InvalidArgumentException::class);
        new PsrDiscoveryCache($this->cache, $this->clock, '');
    }

    public function testDiscoveryEnvelopePreservesDepth(): void
    {
        $value = [];
        for ($i = 0; $i < 509; ++$i) {
            $value = [$value];
        }
        $this->discoveryCache()->resolve('a', fn() => (object) ['issuer' => 'a','extension' => $value]);
        self::assertSame('a', $this->discoveryCache()->resolve('a', fn() => self::fail('unexpected reload'))->metadata()->issuer);
    }
}
