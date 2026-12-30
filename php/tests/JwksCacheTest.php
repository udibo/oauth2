<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response};
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\OAuth2Error;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Resource\{JwksTokenReader,TokenProjection};
use Udibo\OAuth2\Testing\ManualClock;

final class JwksCacheTest extends TestCase
{
    private stdClass $suite;
    private ManualClock $clock;
    /** @var array<string,string> */
    private array $items = [];
    private bool $readable = true;
    private bool $writable = true;
    private int $ttl = 0;
    /** @var list<string> */
    private array $fetched = [];
    private ?Closure $endpoint;
    /** @var array<string,string> */
    private array $tokens = [];

    protected function setUp(): void
    {
        $this->suite = json_decode(file_get_contents('../conformance/vectors/jws.json'));
        $this->clock = new ManualClock(new DateTimeImmutable('@' . $this->suite->now));
        $this->publish('es256-a');
    }

    private function publish(string ...$names): void
    {
        $keys = array_map(function (string $name): stdClass {
            $key = clone $this->suite->keys->{$name};
            unset($key->d,$key->p,$key->q,$key->dp,$key->dq,$key->qi);
            return $key;
        }, $names);
        $this->endpoint = static fn() => new Response(200, [], json_encode(['keys' => $keys]));
    }

    private function down(): void
    {
        $this->endpoint = static fn() => new Response(503, [], '{}');
    }

    private function token(string $name = 'es256-a', ?string $issuer = null): string
    {
        if (isset($this->tokens["$name $issuer"])) {
            return $this->tokens["$name $issuer"];
        }
        $claims = clone $this->suite->sign[0]->payload;
        $claims->iss = $issuer ?? $this->suite->issuer;
        $claims->exp = $this->suite->now + 1000000;
        return $this->tokens["$name $issuer"] = (new SigningKey($this->suite->keys->{$name}))->sign($claims, 'at+jwt')->expose();
    }

    private function cache(): CacheInterface
    {
        $cache = $this->createStub(CacheInterface::class);
        $cache->method('get')->willReturnCallback(fn($key) => $this->readable ? $this->items[$key] ?? null : throw new RuntimeException('cache down'));
        $cache->method('set')->willReturnCallback(function ($key, $value, $ttl) {
            if (!$this->writable) {
                throw new RuntimeException('cache down');
            }
            $this->items[$key] = $value;
            $this->ttl = $ttl;
            return true;
        });
        return $cache;
    }

    private function reader(bool $cached = true, ?string $issuer = null, string $url = 'https://as.test/keys', int $stale = 86400, int $interval = 30): JwksTokenReader
    {
        $transport = $this->createStub(ClientInterface::class);
        $transport->method('sendRequest')->willReturnCallback(function ($request) {
            $this->fetched[] = (string) $request->getUri();
            return ($this->endpoint)();
        });
        $factory = new Psr17Factory();
        return new JwksTokenReader(new ClientHttp($transport, $factory, $factory), $this->clock, $issuer ?? $this->suite->issuer, $this->suite->audience, $url, TokenProjection::standard(), maxStaleSeconds: $stale, minFetchIntervalSeconds: $interval, jwksCache: $cached ? $this->cache() : null);
    }

    /** Each call is a new PHP-FPM request: nothing but the cache survives. */
    private function request(?string $token = null, bool $cached = true): string
    {
        try {
            return $this->reader($cached)->getToken($token ?? $this->token()) === null ? 'refused' : 'accepted';
        } catch (OAuth2Error $error) {
            return $error->error->value;
        }
    }

    private function record(): stdClass
    {
        self::assertCount(1, $this->items);
        return json_decode($this->items[array_key_first($this->items)], flags: JSON_THROW_ON_ERROR);
    }

    private function change(array $fields): void
    {
        $this->items[array_key_first($this->items)] = json_encode([...(array) $this->record(), ...$fields]);
    }

    public function testRequestsShareOneFetchForTenMinutes(): void
    {
        foreach (range(1, 20) as $_) {
            self::assertSame('accepted', $this->request());
        }
        $this->clock->advance(600);
        self::assertSame('accepted', $this->request());
        self::assertCount(1, $this->fetched);
        $this->clock->advance(1);
        self::assertSame('accepted', $this->request());
        self::assertCount(2, $this->fetched);
    }

    public function testWithoutACacheEveryRequestFetches(): void
    {
        foreach (range(1, 3) as $_) {
            self::assertSame('accepted', $this->request(cached: false));
        }
        self::assertCount(3, $this->fetched);
        $this->down();
        self::assertSame('temporarily_unavailable', $this->request(cached: false));
        self::assertSame('temporarily_unavailable', $this->request(cached: false));
        self::assertCount(5, $this->fetched);
        self::assertSame([], $this->items);
    }

    public function testStoredKeysOutliveAnOutageForADayAndNoLonger(): void
    {
        $this->request();
        $this->down();
        $this->clock->advance(86400);
        self::assertSame('accepted', $this->request());
        self::assertSame('accepted', $this->request());
        self::assertCount(2, $this->fetched);
        $this->clock->advance(29);
        self::assertSame('temporarily_unavailable', $this->request());
        self::assertCount(2, $this->fetched);
        self::assertSame(86400, $this->ttl);
    }

    public function testOtherWorkersUseStaleKeysWhileOneRefreshes(): void
    {
        $this->request();
        $this->clock->advance(601);
        $during = [];
        $this->endpoint = function () use (&$during) {
            $this->down();
            $during[] = $this->request();
            return new Response(503, [], '{}');
        };
        self::assertSame('accepted', $this->request());
        self::assertSame(['accepted'], $during);
        self::assertCount(2, $this->fetched);
    }

    public function testUnknownKeyIdsFetchOncePerIntervalAcrossRequests(): void
    {
        $this->request();
        $this->clock->advance(30);
        foreach (range(1, 10) as $_) {
            self::assertSame('refused', $this->request($this->token('rs256-a')));
        }
        self::assertCount(2, $this->fetched);
        $this->publish('rs256-a');
        $this->clock->advance(29);
        self::assertSame('refused', $this->request($this->token('rs256-a')));
        $this->clock->advance(1);
        self::assertSame('accepted', $this->request($this->token('rs256-a')));
        self::assertSame('refused', $this->request());
        self::assertCount(3, $this->fetched);
    }

    public function testFailuresWithoutKeysBackOffAcrossRequests(): void
    {
        $this->down();
        $attempts = [];
        foreach (range(0, 130) as $second) {
            $before = count($this->fetched);
            self::assertSame('temporarily_unavailable', $this->request());
            self::assertSame('temporarily_unavailable', $this->request());
            self::assertLessThanOrEqual($before + 1, count($this->fetched));
            if (count($this->fetched) > $before) {
                $attempts[] = $second;
            }
            $this->clock->advance(1);
        }
        self::assertSame([0,1,3,7,15,31,61,91,121], $attempts);
        $this->publish('es256-a');
        $this->clock->advance(30);
        self::assertSame('accepted', $this->request());
        self::assertSame(0, $this->record()->failures);
    }

    public function testOneWorkerProbesAFailingEndpointWhileOthersFailFast(): void
    {
        $this->down();
        $this->request();
        $this->clock->advance(1);
        $during = [];
        $this->endpoint = function () use (&$during) {
            $this->down();
            $during[] = $this->request();
            return new Response(503, [], '{}');
        };
        self::assertSame('temporarily_unavailable', $this->request());
        self::assertSame(['temporarily_unavailable'], $during);
        self::assertCount(2, $this->fetched);
    }

    public function testAFirstFetchInProgressRefusesNobody(): void
    {
        $healthy = $this->endpoint;
        $during = [];
        $this->endpoint = function () use (&$during, $healthy) {
            $this->endpoint = $healthy;
            $during[] = $this->request();
            return new Response(503, [], '{}');
        };
        self::assertSame('accepted', $this->request());
        self::assertSame(['accepted'], $during);
        self::assertSame('accepted', $this->request());
        self::assertCount(2, $this->fetched);
    }

    public function testALateAnswerNeverReplacesANewerKeySet(): void
    {
        $old = $this->endpoint;
        $this->endpoint = function () use ($old) {
            $this->clock->advance(3);
            $this->publish('rs256-a');
            self::assertSame('accepted', $this->request($this->token('rs256-a')));
            return $old();
        };
        self::assertSame('accepted', $this->request());
        self::assertSame('refused', $this->request());
        self::assertSame($this->suite->now + 3, $this->record()->loaded);
    }

    public function testKeyAgeCountsFromTheStartOfTheFetch(): void
    {
        $answer = $this->endpoint;
        $this->endpoint = function () use ($answer) {
            $this->clock->advance(4);
            return $answer();
        };
        $this->request();
        self::assertSame($this->suite->now, $this->record()->loaded);
    }

    public function testIssuersAndKeyUrlsNeverShareKeys(): void
    {
        $this->request();
        $this->publish('rs256-a');
        self::assertNull($this->reader(issuer: 'https://other.test')->getToken($this->token(issuer: 'https://other.test')));
        self::assertNull($this->reader(url: 'https://as.test/other')->getToken($this->token()));
        self::assertCount(3, $this->items);
        self::assertSame('accepted', $this->request());
        self::assertSame(['https://as.test/keys','https://as.test/keys','https://as.test/other'], $this->fetched);
    }

    #[DataProvider('unusableRecords')]
    public function testAnUnusableRecordIsFetchedAgain(string|array $record): void
    {
        $this->request();
        if (is_array($record)) {
            $this->change(array_map(fn($value) => $value === 'future' ? $this->suite->now + 31 : $value, $record));
        } else {
            $this->items[array_key_first($this->items)] = $record;
        }
        self::assertSame('accepted', $this->request());
        self::assertSame('accepted', $this->request());
        self::assertCount(2, $this->fetched);
    }

    public static function unusableRecords(): array
    {
        return [
            'not JSON' => ['{"keys":['], 'a list' => ['[]'], 'no fields' => ['{}'],
            'keys not a list' => [['keys' => 'x']], 'too many keys' => [['keys' => array_fill(0, 129, new stdClass())]],
            'keys without a time' => [['loaded' => null]], 'time as text' => [['loaded' => '1']], 'negative time' => [['loaded' => -1]],
            'loaded in the future' => [['loaded' => 'future']], 'attempt in the future' => [['attempt' => 'future']],
            'no attempt' => [['attempt' => null]], 'no wait' => [['wait' => null]], 'negative wait' => [['wait' => -1]],
            'negative failures' => [['failures' => -1]], 'fraction of a failure' => [['failures' => 0.5]],
        ];
    }

    public function testAHugeStoredWaitCannotStopRefreshes(): void
    {
        $this->request();
        $this->change(['wait' => PHP_INT_MAX]);
        $this->clock->advance(30);
        $this->publish('rs256-a');
        self::assertSame('accepted', $this->request($this->token('rs256-a')));
    }

    public function testAHugeStoredFailureCountStillRetries(): void
    {
        $this->down();
        $this->request();
        $this->change(['failures' => PHP_INT_MAX]);
        $this->clock->advance(1);
        self::assertSame('temporarily_unavailable', $this->request());
        $this->publish('es256-a');
        $this->clock->advance(30);
        self::assertSame('accepted', $this->request());
    }

    public function testServersWithSlightlyDifferentClocksShareKeys(): void
    {
        $this->request();
        $this->clock = new ManualClock(new DateTimeImmutable('@' . ($this->suite->now - 30)));
        self::assertSame('accepted', $this->request());
        self::assertCount(1, $this->fetched);
    }

    public function testAnUnavailableCacheFallsBackToFetching(): void
    {
        $this->readable = $this->writable = false;
        self::assertSame('accepted', $this->request());
        self::assertSame('accepted', $this->request());
        self::assertCount(2, $this->fetched);
        $worker = $this->reader();
        self::assertNotNull($worker->getToken($this->token()));
        self::assertNotNull($worker->getToken($this->token()));
        self::assertCount(3, $this->fetched);
        $this->down();
        self::assertSame('temporarily_unavailable', $this->request());
    }

    public function testAReadOnlyCacheDoesNotMakeALongRunningWorkerFetchForEachRequest(): void
    {
        $this->request();
        $this->writable = false;
        $this->down();
        $this->clock->advance(601);
        $worker = $this->reader();
        foreach (range(1, 3) as $_) {
            self::assertNotNull($worker->getToken($this->token()));
        }
        self::assertCount(2, $this->fetched);
    }

    public function testStoredKeysMatchThePublishedOnesAndHoldNothingElse(): void
    {
        $names = ['es256-a','rs256-a'];
        $this->publish(...$names);
        $published = json_decode((string) ($this->endpoint)()->getBody())->keys;
        $leaked = clone $this->suite->keys->{'es256-a'};
        self::assertObjectHasProperty('d', $leaked);
        $extra = clone $published[0];
        $extra->{'x5c'} = ['certificate'];
        $this->endpoint = static fn() => new Response(200, [], json_encode(['keys' => [...$published,$leaked,$extra,'text']]));
        $token = $this->token();
        self::assertSame('accepted', $this->request($token));
        $record = $this->record();
        self::assertEquals([...$published,$published[0]], $record->keys);
        self::assertSame(['keys','loaded','attempt','wait','failures'], array_keys((array) $record));
        self::assertStringNotContainsString(explode('.', $token)[2], json_encode($record));
        foreach ($names as $name) {
            self::assertSame('accepted', $this->request($this->token($name)));
        }
        self::assertCount(1, $this->fetched);
    }

    public function testEveryVectorGetsTheSameAnswerFromStoredKeys(): void
    {
        $this->publish(...array_keys((array) $this->suite->keys));
        $this->request();
        $uncached = $this->reader(false, url: 'https://as.test/direct');
        foreach ($this->suite->verify as $row) {
            self::assertSame($uncached->getToken($row->token) !== null, $this->reader()->getToken($row->token) !== null, $row->name);
        }
        self::assertSame(['https://as.test/keys','https://as.test/direct'], $this->fetched);
    }

    public function testAZeroStaleLimitStillStoresTheRecord(): void
    {
        self::assertNotNull($this->reader(stale: 0, interval: 0)->getToken($this->token()));
        self::assertSame(1, $this->ttl);
    }
}
