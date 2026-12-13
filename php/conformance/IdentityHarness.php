<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{DefaultAccountLockout, LockoutFailureResult, LockoutStatus};
use Udibo\OAuth2\Store\{Database, LockoutRecord, LockoutStoreInterface, MemoryLockoutStore};
use Udibo\OAuth2\Testing\ManualClock;

/** Test-only fault adapter and dispatcher for conformance/identity-ops.yaml. */
final class IdentityHarness implements LockoutStoreInterface
{
    private ManualClock $clock;
    private MemoryLockoutStore $store;
    private DefaultAccountLockout $lockout;
    private array $faults = [];
    private array $fired = [];
    private array $visits = [];
    private array $before = [];

    public function __construct()
    {
        $this->clock = new ManualClock(Database::instant(1000000000000));
    }

    private static function options(stdClass $input, array $names): void
    {
        if (array_diff(array_keys((array) $input), $names) !== []) {
            throw new InvalidArgumentException('Unsupported identity option');
        }
    }

    private function configure(stdClass $input): void
    {
        self::options($input, ['password', 'lockout', 'faults']);
        if ((array) ($input->password ?? []) !== ['iterations' => 10]) {
            throw new InvalidArgumentException('Unsupported password configuration');
        }
        $options = $input->lockout ?? new stdClass();
        self::options($options, ['max_attempts', 'lock_duration_ms', 'store']);
        $store = $options->store ?? new stdClass();
        self::options($store, ['max_entries', 'ttl_ms']);
        $limits = [];
        foreach (['max_entries' => 'maxEntries', 'ttl_ms' => 'ttlMs'] as $name => $target) {
            if (property_exists($store, $name)) {
                $limits[$target] = $store->$name === 'unbounded' ? null : $store->$name;
            }
        }
        $this->store = new MemoryLockoutStore($this->clock, ...$limits);
        $limits = [];
        if (isset($options->max_attempts)) {
            $limits['maxAttempts'] = $options->max_attempts;
        }
        if (isset($options->lock_duration_ms)) {
            $limits['lockDurationMs'] = $options->lock_duration_ms === 'unbounded' ? PHP_INT_MAX : $options->lock_duration_ms;
        }
        $this->lockout = new DefaultAccountLockout($this, $this->clock, ...$limits);
        $this->arm($input->faults ?? new stdClass());
    }

    private function arm(stdClass $faults): void
    {
        self::options($faults, ['lockout_store.get', 'lockout_store.increment', 'lockout_store.release', 'lockout_store.clear', 'lockout_store.lock']);
        foreach ($faults as $fault) {
            self::options($fault, ['plain', 'after', 'times', 'before', 'refuse', 'optional']);
        }
        $this->faults = (array) $faults;
        $this->visits = $this->fired = [];
    }

    private function hit(string $method): bool
    {
        $point = 'lockout_store.' . $method;
        $fault = $this->faults[$point] ?? null;
        if ($fault === null) {
            return false;
        }
        $visits = $this->visits[$point] ?? 0;
        $this->visits[$point] = $visits + 1;
        $hits = $this->fired[$point] ?? 0;
        if ($visits < ($fault->after ?? 0) || $hits >= ($fault->times ?? PHP_INT_MAX)) {
            return false;
        }
        $this->fired[$point] = $hits + 1;
        foreach ($fault->before ?? [] as $step) {
            if (isset($step->clock)) {
                $this->move($step->clock);
            } else {
                $this->before[] = ['op' => $step->call] + $this->answer($step->call, $step->args);
            }
        }
        if ($fault->plain ?? false) {
            throw new RuntimeException('Injected storage failure');
        }
        return $fault->refuse ?? false;
    }

    public function get(string $userId, DateTimeImmutable $now): ?LockoutRecord
    {
        $this->hit('get');
        return $this->store->get($userId, $now);
    }

    public function increment(string $userId, DateTimeImmutable $now): LockoutRecord
    {
        $this->hit('increment');
        return $this->store->increment($userId, $now);
    }

    public function set(string $userId, LockoutRecord $record): void
    {
        $this->store->set($userId, $record);
    }

    public function lock(string $userId, LockoutRecord $record, DateTimeImmutable $now): ?DateTimeImmutable
    {
        return $this->hit('lock') ? null : $this->store->lock($userId, $record, $now);
    }

    public function release(string $userId, int $maxAttempts, DateTimeImmutable $now): void
    {
        $this->hit('release');
        $this->store->release($userId, $maxAttempts, $now);
    }

    public function clear(string $userId): void
    {
        $this->hit('clear');
        $this->store->clear($userId);
    }

    private function move(stdClass $input): int
    {
        $now = $input->set_ms ?? (Database::ms($this->clock->now()) + $input->advance_ms);
        $this->clock->set(Database::instant($now));
        return $now;
    }

    private function answer(string $op, stdClass $args): array
    {
        try {
            $user = $args->user ?? '';
            $result = match ($op) {
                'lockout_store.size' => ['size' => count($this->store)],
                'lockout_store.increment' => $this->increment($user, Database::instant($args->at_ms)),
                'lockout_store.get' => $this->get($user, Database::instant($args->at_ms)),
                'lockout.reserve' => $this->lockout->reserveAttempt($user),
                'lockout.status' => $this->lockout->status($user),
                'lockout.release' => $this->lockout->releaseAttempt($user),
                'lockout.reset' => $this->lockout->reset($user),
                default => throw new BadMethodCallException('Unsupported identity operation'),
            };
        } catch (RuntimeException) {
            return ['error' => ['code' => 'unexpected']];
        }
        if ($result instanceof LockoutRecord || $result instanceof LockoutStatus || $result instanceof LockoutFailureResult) {
            $ok = ['failures' => $result->failures, 'locked_until_ms' => $result->lockedUntil === null ? null : Database::ms($result->lockedUntil)];
            if (!$result instanceof LockoutRecord) {
                $ok['locked'] = $result->locked;
            }
            if ($result instanceof LockoutFailureResult) {
                $ok['just_locked'] = $result->justLocked;
            }
        } else {
            $ok = in_array($op, ['lockout.reset', 'lockout.release'], true) ? new stdClass() : $result;
        }
        return ['ok' => $ok, 'now_ms' => Database::ms($this->clock->now())];
    }

    private function call(stdClass $input): array
    {
        $this->before = [];
        $result = $this->answer($input->op, $input->args);
        if ($this->before !== []) {
            $result['before_answers'] = $this->before;
        }
        return $result;
    }

    public function dispatch(string $method, string $path, stdClass $body): array
    {
        if ($method === 'GET' && $path === 'faults') {
            return [200, ['fired' => (object) $this->fired]];
        }
        if ($method !== 'POST') {
            return [405, []];
        }
        try {
            switch ($path) {
                case 'configure':
                    $this->configure($body);
                    return [204, []];
                case 'faults':
                    $this->arm($body);
                    return [204, []];
                case 'clock':
                    return [200, ['now_ms' => $this->move($body)]];
                case 'call':
                    return [200, $this->call($body)];
                case 'batch':
                    return [200, ['answers' => array_map($this->call(...), $body->calls)]];
                case 'parallel':
                    $tasks = [];
                    foreach ($body->calls as $call) {
                        $task = new Fiber(function () use ($call) {
                            Fiber::suspend();
                            return $this->call($call);
                        });
                        $task->start();
                        $tasks[] = $task;
                    }
                    return [200, ['answers' => array_map(static function (Fiber $task) {
                        $task->resume();
                        return $task->getReturn();
                    }, $tasks)]];
                default:
                    return [404, []];
            }
        } catch (BadMethodCallException) {
            return [404, []];
        } catch (InvalidArgumentException|TypeError) {
            return [400, ['error' => 'invalid identity configuration or call']];
        }
    }

    /** Private SQLite state only. No request accepts serialized input. */
    public function snapshot(): string
    {
        return base64_encode(serialize($this));
    }

    public static function restore(string $snapshot): self
    {
        $value = unserialize(base64_decode($snapshot, true), ['allowed_classes' => [
            self::class, ManualClock::class, DateTimeImmutable::class, stdClass::class,
            DefaultAccountLockout::class, MemoryLockoutStore::class, LockoutRecord::class,
        ]]);
        return $value instanceof self ? $value : throw new UnexpectedValueException('Invalid test snapshot');
    }
}
