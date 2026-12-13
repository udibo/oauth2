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
    use Udibo\OAuth2\Testing\Contract\SessionStoreContract;
    use PasskeyChallengeStoreContract;
    use DpopReplayStoreContract;
    use RateLimitStoreContract;
    protected function browserClock(): ManualClock
    {
        return $this->clock;
    }
    public function testBrowserLookupBoundary(): void
    {
        $store = $this->browserSessions();
        foreach (['',Secret::PLACEHOLDER] as $value) {
            self::assertNull($store->read($value));
            $store->destroy($value);
            foreach ([fn() => $store->withRefreshLock($value, static fn() => true),fn() => $store->update($value, $this->browserData())] as $operation) {
                try {
                    $operation();
                    self::fail();
                } catch (Udibo\OAuth2\Bff\SessionUnavailable) {
                    $this->addToAssertionCount(1);
                }
            }
        }
        $this->clock->set(new DateTimeImmutable('@123.900'));
        $cookie = $store->create($this->browserData())->expose();
        $this->clock->set(new DateTimeImmutable('@183.100'));
        self::assertNotNull($store->read($cookie));
        self::assertSame(0, $store->destroyByLogout(new Udibo\OAuth2\Client\LogoutTokenSubject('local', null)));
        self::assertSame(1, $store->destroyByLogout(new Udibo\OAuth2\Client\LogoutTokenSubject('op', null)));
        self::assertNull($store->read($cookie));
        $this->expectException(Udibo\OAuth2\Bff\SessionUnavailable::class);
        $store->withRefreshLock($cookie, static fn() => true);
    }

    private ?Udibo\OAuth2\Bff\MemorySessionStore $browser = null;
    private Revolt\EventLoop\Driver $driver;
    protected function browserSessions(): Udibo\OAuth2\Bff\MemorySessionStore
    {
        return $this->browser ??= new Udibo\OAuth2\Bff\MemorySessionStore($this->clock, 60, $this->driver = (new Revolt\EventLoop\DriverFactory())->create());
    }
    protected function competeForSession(#[SensitiveParameter] string $cookie, bool $throw): array
    {
        $values = [];
        $store = $this->browserSessions();
        foreach ([0,1] as $i) {
            $this->driver->queue(function () use ($store, $i, $cookie, $throw, &$values): void {
                try {
                    $store->withRefreshLock($cookie, function ($lease) use ($store, $i, $cookie, $throw, &$values): void {
                        $session = $store->read($cookie);
                        self::assertNotNull($session);
                        $values[] = $value = (int) $session->tokens->accessToken->expose();
                        if ($i === 0) {
                            $pause = $this->driver->getSuspension();
                            $this->driver->queue(static fn() => $pause->resume());
                            $pause->suspend();
                            if ($throw) {
                                throw new DomainException();
                            }
                        }
                        $lease->update($this->browserData((string) ($value + 1)));
                    });
                } catch (DomainException) {
                }
            });
        }
        $this->driver->run();
        return $values;
    }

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
