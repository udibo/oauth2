<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\{MemoryDpopReplayStore, MemoryRateLimitStore};
use Udibo\OAuth2\Testing\Contract\{DpopReplayStoreContract, RateLimitStoreContract};
use Udibo\OAuth2\Testing\ManualClock;
use Symfony\Component\Yaml\Yaml;

final class MemoryStoreTest extends TestCase
{
    use DpopReplayStoreContract;
    use RateLimitStoreContract;

    private ManualClock $clock;
    private MemoryDpopReplayStore $replay;
    private MemoryRateLimitStore $rates;

    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@123'));
        $this->replay = new MemoryDpopReplayStore($this->clock);
        $this->rates = new MemoryRateLimitStore();
    }

    protected function replayStore(): MemoryDpopReplayStore
    {
        return $this->replay;
    }

    protected function replayNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function rateStore(): MemoryRateLimitStore
    {
        return $this->rates;
    }

    /**
     * @template T
     * @param Closure():T $operation
     * @return list<T>
     */
    private function race(int $workers, Closure $operation): array
    {
        $tasks = [];
        for ($i = 0; $i < $workers; ++$i) {
            $task = new Fiber(static function () use ($operation) {
                Fiber::suspend();
                return $operation();
            });
            $task->start();
            $tasks[] = $task;
        }
        $results = [];
        foreach ($tasks as $task) {
            $task->resume();
            $results[] = $task->getReturn();
        }
        return $results;
    }

    protected function raceSpends(string $key, DateTimeImmutable $expiry, int $workers): array
    {
        return $this->race($workers, fn() => $this->replay->spend($key, $expiry));
    }

    protected function raceIncrements(string $key, int $windowMs, int $nowMs, int $workers): array
    {
        return $this->race($workers, fn() => $this->rates->increment($key, $windowMs, $nowMs)->count);
    }

    public function testWorkerSweep(): void
    {
        $this->replay->spend('a', $this->clock->now());
        $this->clock->advance(60);
        self::assertTrue($this->replay->spend('a', $this->clock->now()));
        /** @var array{defaults:list<array{name:string,value:int}>} $spec */
        $spec = Yaml::parseFile('../spec/identity.yaml');
        $defaults = array_column($spec['defaults'], 'value', 'name');
        $max = $defaults['rate_store_max_entries'];
        $this->rates->increment('expired', 1, 0);
        $this->rates->increment('hot', 60, 1);
        $this->rates->increment('hot', 60, 1);
        for ($i = 0; $i < $max; ++$i) {
            $this->rates->increment((string) $i, 60, 1);
        }
        self::assertLessThanOrEqual($max, $this->rates->size());
        self::assertSame(3, $this->rates->increment('hot', 60, 1)->count);
        $this->expectException(InvalidArgumentException::class);
        $this->rates->increment('key', 0, 1);
    }
}
