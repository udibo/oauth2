<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Persistent account lockouts. Install schema/lockout.sql before opening a store. */
final class PdoLockoutStore extends ReferenceLockoutStore
{
    private readonly string $driver;

    /** Use a dedicated connection with exception mode enabled. */
    public function __construct(private readonly \PDO $db)
    {
        $this->driver = Database::driver($db, 'udibo_lockouts');
    }

    /** Read a snapshot. An expired lock restarts on the next increment. */
    public function get(string $userId, \DateTimeImmutable $now): ?LockoutRecord
    {
        Database::check($this->db);
        return $this->read(hash('sha256', $userId));
    }

    /** Remove one account's state. */
    public function clear(string $userId): void
    {
        Database::check($this->db);
        $this->remove(hash('sha256', $userId));
    }

    private function remove(string $key): void
    {
        $this->db->prepare('DELETE FROM udibo_lockouts WHERE account_hash = ?')->execute([$key]);
    }

    private function read(string $key): ?LockoutRecord
    {
        $query = $this->db->prepare('SELECT failures,until_ms FROM udibo_lockouts WHERE account_hash = ?');
        $query->execute([$key]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        if ($row === false || ($row[0] === null && $row[1] === null)) {
            return null;
        }
        return new LockoutRecord(self::integer($row[0]), $row[1] === null ? null : Database::instant(self::integer($row[1])));
    }

    private static function deadline(?LockoutRecord $record): ?int
    {
        return $record?->lockedUntil === null ? null : Database::ms($record->lockedUntil);
    }

    private static function integer(mixed $value): int
    {
        if (!is_int($value) && !(is_string($value) && (string) (int) $value === $value)) {
            throw new \UnexpectedValueException('Malformed lockout counter');
        }
        return (int) $value;
    }

    protected function update(string $userId, ?\DateTimeImmutable $now, bool $touch, \Closure $edit): ?LockoutRecord
    {
        $key = hash('sha256', $userId);
        Database::check($this->db);
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE account_hash = account_hash'
            : 'ON CONFLICT(account_hash) DO UPDATE SET account_hash = excluded.account_hash';
        $this->db->beginTransaction();
        try {
            $this->db->prepare("INSERT INTO udibo_lockouts (account_hash) VALUES (?) $conflict")->execute([$key]);
            $next = $edit($this->read($key));
            if ($next === null) {
                $this->remove($key);
            } else {
                $this->db->prepare('UPDATE udibo_lockouts SET failures = ?, until_ms = ? WHERE account_hash = ?')
                    ->execute([$next->failures, $next->lockedUntil === null ? null : Database::ms($next->lockedUntil), $key]);
            }
            $actual = $this->read($key);
            if ($actual?->failures !== $next?->failures || self::deadline($actual) !== self::deadline($next)) {
                throw new \RuntimeException('Lockout transition did not persist');
            }
            $this->db->commit();
            return $next;
        } catch (\Throwable $error) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $error;
        }
    }
}
