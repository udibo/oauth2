<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;

/**
 * Shared replay and rate-limit windows. Install schema/windows.sql on a transactional
 * database first. Give each worker its own connection with exception mode enabled.
 */
final readonly class PdoWindowStore implements DpopReplayStoreInterface, RateLimitStoreInterface
{
    private string $driver;

    /** Use SQLite, PostgreSQL or MySQL/MariaDB with InnoDB. */
    public function __construct(private \PDO $connection, private ClockInterface $clock)
    {
        $driver = $connection->getAttribute(\PDO::ATTR_DRIVER_NAME);
        if (!in_array($driver, ['sqlite', 'pgsql', 'mysql'], true)
            || $connection->getAttribute(\PDO::ATTR_ERRMODE) !== \PDO::ERRMODE_EXCEPTION) {
            throw new \InvalidArgumentException('Expected pdo_sqlite, pdo_pgsql or pdo_mysql in exception mode');
        }
        if ($driver === 'mysql') {
            $engine = $connection->query("SELECT ENGINE FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'udibo_windows'");
            if ($engine === false || $engine->fetchColumn() !== 'InnoDB') {
                throw new \InvalidArgumentException('Install udibo_windows with ENGINE=InnoDB before using the store');
            }
        }
        $this->driver = $driver;
    }

    /** Claim a replay key in a transaction separate from rate-limit keys. */
    public function spend(string $key, \DateTimeImmutable $expiresAt): bool
    {
        $slot = 'p' . hash('sha256', $key);
        return $this->update($slot, self::ms($expiresAt), null) !== null;
    }

    /** Allocate the next count under the database write lock. */
    public function increment(string $key, int $windowMs, int $nowMs): RateLimitWindow
    {
        if ($windowMs <= 0 || $nowMs > PHP_INT_MAX - $windowMs) {
            throw new \InvalidArgumentException('Invalid rate window');
        }
        return $this->update('r' . hash('sha256', $key), $nowMs + $windowMs, $nowMs)
            ?? throw new \LogicException('Counter update failed');
    }

    /** Delete only this rate-limit window. */
    public function reset(string $key): void
    {
        $this->checkConnection();
        $this->connection->prepare('DELETE FROM udibo_windows WHERE slot = ?')->execute(['r' . hash('sha256', $key)]);
    }

    /** Prune proofs with wall time and counters with the supplied monotonic time in milliseconds. */
    public function prune(int $counterTimeMs): void
    {
        $this->checkConnection();
        $this->connection->prepare("DELETE FROM udibo_windows WHERE (slot LIKE 'p%' AND until_ms <= ?) OR (slot LIKE 'r%' AND until_ms <= ?)")
            ->execute([self::ms($this->clock->now()), $counterTimeMs]);
    }

    private function checkConnection(): void
    {
        if ($this->connection->inTransaction() || $this->connection->getAttribute(\PDO::ATTR_ERRMODE) !== \PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('Window storage requires a dedicated connection in exception mode');
        }
    }

    private static function ms(\DateTimeImmutable $time): int
    {
        return $time->getTimestamp() * 1000 + (int) $time->format('v');
    }

    /** A null counter time denotes a single-use replay claim. */
    private function update(string $slot, int $until, ?int $counterTime): ?RateLimitWindow
    {
        $db = $this->connection;
        $this->checkConnection();
        $db->beginTransaction();
        try {
            // The first statement is a write, including on SQLite. Upserting the
            // row locks both the absent and existing key cases before any read.
            $conflict = $this->driver === 'mysql'
                ? 'ON DUPLICATE KEY UPDATE slot = slot'
                : 'ON CONFLICT(slot) DO UPDATE SET slot = excluded.slot';
            $db->prepare("INSERT INTO udibo_windows (slot, hits, until_ms) VALUES (?, 0, 0) $conflict")->execute([$slot]);
            $query = $db->prepare('SELECT hits, until_ms FROM udibo_windows WHERE slot = ?');
            $query->execute([$slot]);
            $row = $query->fetch(\PDO::FETCH_NUM);
            $query->closeCursor();
            if (!is_array($row) || !is_numeric($row[0]) || !is_numeric($row[1])) {
                throw new \RuntimeException('Invalid stored window');
            }
            $now = $counterTime ?? self::ms($this->clock->now());
            $hits = (int) $row[0];
            $end = (int) $row[1];
            if ($hits > 0 && $end > $now) {
                if ($counterTime === null) {
                    $db->rollBack();
                    return null;
                }
                $until = $end;
            } else {
                $hits = 0;
            }
            $window = new RateLimitWindow($hits + 1, $until);
            $write = $db->prepare('UPDATE udibo_windows SET hits = ?, until_ms = ? WHERE slot = ?');
            $write->execute([$window->count, $until, $slot]);
            if ($write->rowCount() !== 1 && !($counterTime === null && $until <= $now && (int) $row[0] === 1 && $end === $until)) {
                throw new \RuntimeException('Window was not persisted');
            }
            $db->commit();
            return $window;
        } catch (\Throwable $failure) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $failure;
        }
    }
}
