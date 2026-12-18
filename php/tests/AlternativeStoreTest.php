<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\AuthRequestRecord;
use Udibo\OAuth2\Testing\{ManualClock,Contract\ScopedAuthRequestStorageContract,Contract\SingleCodeOtpStoreContract};
use Udibo\OAuth2\Store\{MemoryOtpStore,MemoryAuthRequestStorage,OtpRecord,OtpStoreInterface,AuthRequestStorageInterface};

/** Exercise the optional policies in the published traits using private fixture adapters. */
final class AlternativeStoreTest extends TestCase
{
    use ScopedAuthRequestStorageContract;
    use Udibo\OAuth2\Testing\Contract\DurableAuthRequestStorageContract;
    use SingleCodeOtpStoreContract;
    private OtpStoreInterface $store;
    private AuthRequestStorageInterface $pendingStore;
    private ManualClock $clock;
    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@1000000000'));
        $this->store = new class implements OtpStoreInterface {
            private MemoryOtpStore $inner;
            public function __construct()
            {
                $this->inner = new MemoryOtpStore();
            }
            public function create(#[SensitiveParameter] OtpRecord $record): void
            {
                $this->inner->invalidate($record->email, $record->purpose);
                $this->inner->create($record);
            }
            public function findActive(string $email, string $purpose): ?OtpRecord
            {
                return $this->inner->findActive($email, $purpose);
            }
            public function consume(string $id, ?string $subject = null): bool
            {
                return $this->inner->consume($id, $subject);
            }
            public function invalidateById(string $id): void
            {
                $this->inner->invalidateById($id);
            }
            public function invalidate(string $email, string $purpose): void
            {
                $this->inner->invalidate($email, $purpose);
            }
            public function recordAttempt(string $id): int
            {
                return $this->inner->recordAttempt($id);
            }
        };
        $this->pendingStore = new class (new MemoryAuthRequestStorage($this->clock, 60000), $this->clock) implements AuthRequestStorageInterface {
            private ArrayObject $expires;
            public function __construct(private MemoryAuthRequestStorage $inner, private ManualClock $clock)
            {
                $this->expires = new ArrayObject();
            }
            public function get(#[SensitiveParameter] string $state): ?AuthRequestRecord
            {
                return $this->inner->get($state);
            }
            public function set(#[SensitiveParameter] string $state, #[SensitiveParameter] AuthRequestRecord $value): void
            {
                $this->inner->set($state, $value);
                $this->expires[$state] = $value->createdAt->getTimestamp() + 60;
            }
            public function take(#[SensitiveParameter] string $state): ?AuthRequestRecord
            {
                return $this->inner->take($state);
            }
            public function delete(#[SensitiveParameter] string $state): void
            {
                $this->inner->delete($state);
            }
            public function clear(): void
            {
                foreach ($this->expires as $state => $deadline) {
                    if ($deadline <= $this->clock->now()->getTimestamp()) {
                        $this->delete((string) $state);
                        unset($this->expires[$state]);
                    }
                }
            }
        };
    }
    protected function otps(): OtpStoreInterface
    {
        return $this->store;
    }
    protected function scopedClearLifetimeSeconds(): int
    {
        return 60;
    }
    protected function requests(): AuthRequestStorageInterface
    {
        return clone $this->pendingStore;
    }
    protected function requestNow(): DateTimeImmutable
    {
        return $this->clock->now();
    }
    private function startTogether(array $values, Closure $task): array
    {
        $workers = [];
        foreach ($values as $value) {
            $worker = new Fiber(static function () use ($task, $value) {
                Fiber::suspend();
                return $task($value);
            });
            $worker->start();
            $workers[] = $worker;
        }
        return array_map(static function (Fiber $worker) {
            $worker->resume();
            return $worker->getReturn();
        }, $workers);
    }
    protected function raceRequests(#[SensitiveParameter] array $states): array
    {
        return $this->startTogether($states, fn(string $state) => $this->requests()->take($state));
    }
    protected function raceOtps(string $id, string $operation): array
    {
        return $this->startTogether(array_fill(0, 8, $id), $operation === 'consume' ? $this->store->consume(...) : $this->store->recordAttempt(...));
    }
}
