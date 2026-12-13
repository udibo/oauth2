<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Client\MemoryDiscoveryCache;
use Udibo\OAuth2\Testing\ManualClock;

final class MemoryDiscoveryTest extends TestCase
{
    use Udibo\OAuth2\Testing\Contract\IndependentDiscoveryCacheContract;

    protected function discoveryCache(): MemoryDiscoveryCache
    {
        return new MemoryDiscoveryCache(new ManualClock(new DateTimeImmutable('@123')));
    }

    public function testDiscoverySnapshotAndClock(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@123'));
        $cache = new MemoryDiscoveryCache($clock, 1000, 2);
        $count = 0;
        $get = static function (string $issuer) use ($cache, &$count) {
            return $cache->resolve($issuer, static function () use ($issuer, &$count) {
                ++$count;
                return (object) ['issuer' => $issuer, 'object' => (object) ['0' => new stdClass()]];
            });
        };
        $first = $get('a');
        $first->metadata()->object->{'0'}->mutated = true;
        $get('b');
        self::assertEquals(new stdClass(), $get('a/')->metadata()->object->{'0'});
        $get('c');
        $get('b');
        self::assertSame(4, $count);
        $clock->advance(1);
        $get('c');
        $cache->delete('c');
        $get('c');
        $cache->clear();
        $get('c');
        self::assertSame(7, $count);
        foreach ([fn() => new MemoryDiscoveryCache($clock, -1),fn() => new MemoryDiscoveryCache($clock, 100, -1),fn() => $get('')] as $bad) {
            try {
                $bad();
                self::fail('Expected invalid cache input to throw');
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }
        $this->expectException(UnexpectedValueException::class);
        $cache->resolve('a', fn() => (object) ['issuer' => 'b']);
    }

    public function testDiscoveryNumericKeys(): void
    {
        $cache = new MemoryDiscoveryCache(new ManualClock(new DateTimeImmutable('@123')), null, 1);
        foreach (['1','2','0'] as $key) {
            self::assertSame($key, $cache->resolve($key, fn() => (object) ['issuer' => $key])->metadata()->issuer);
        }
    }

    public function testDiscoveryUnreadableSnapshotIsNeverStored(): void
    {
        $cache = $this->discoveryCache();
        $value = [];
        for ($i = 0; $i < 510; ++$i) {
            $value = [$value];
        }
        try {
            $cache->resolve('a', fn() => (object) ['issuer' => 'a','extension' => $value]);
            self::fail('Expected refusal at the depth boundary');
        } catch (JsonException $failure) {
            self::assertSame(JSON_ERROR_DEPTH, $failure->getCode());
        }
        self::assertSame('a', $cache->resolve('a', fn() => (object) ['issuer' => 'a'])->metadata()->issuer);
    }
}
