<?php

declare(strict_types=1);

use Udibo\OAuth2\Testing\Contract\PasskeyChallengeStoreContract;
use Udibo\OAuth2\Store\{PasskeyChallenge, PasskeyCeremonyKind, MemoryPasskeyChallengeStore};
use Udibo\OAuth2\Secret;
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\{MemoryDpopReplayStore, MemoryRateLimitStore};
use Udibo\OAuth2\Testing\Contract\{DpopReplayStoreContract, RateLimitStoreContract};
use Udibo\OAuth2\Testing\ManualClock;
use Symfony\Component\Yaml\Yaml;

final class MemoryStoreTest extends TestCase
{
    use PasskeyChallengeStoreContract;
    use DpopReplayStoreContract;
    use RateLimitStoreContract;

    private MemoryPasskeyChallengeStore $passkeys;
    private ManualClock $clock;
    private MemoryDpopReplayStore $replay;
    private MemoryRateLimitStore $rates;

    protected function challengeNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }

    protected function challenges(): MemoryPasskeyChallengeStore
    {
        return $this->passkeys;
    }

    protected function raceChallenges(#[\SensitiveParameter] string $id, int $workers): array
    {
        return $this->race($workers, fn() => $this->passkeys->take($id));
    }

    public function testChallengeConfiguration(): void
    {
        $fixture = $this->fixtureChallenge();
        $this->passkeys->put('test', $fixture);
        $this->clock->advance(60);
        $this->passkeys->put('next', $this->fixtureChallenge());
        self::assertNull($this->passkeys->take('test'));
        try {
            self::assertNull($this->passkeys->take(Secret::PLACEHOLDER));
            $this->passkeys->put('', $fixture);
            self::fail('Empty ceremony identifier');
        } catch (InvalidArgumentException $e) {
            self::assertNotSame('', $e->getMessage());
        }
        $this->expectException(InvalidArgumentException::class);
        new PasskeyChallenge('test', PasskeyCeremonyKind::Registration, 'example.org', $this->clock->now());
    }

    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@123'));
        $this->passkeys = new MemoryPasskeyChallengeStore($this->clock);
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
