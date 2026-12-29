<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal Common driver, engine and transaction checks. */
final class Database
{
    public static function driver(\PDO $connection, string $table): string
    {
        $driver = $connection->getAttribute(\PDO::ATTR_DRIVER_NAME);
        if (!in_array($driver, ['sqlite', 'pgsql', 'mysql'], true)
            || $connection->getAttribute(\PDO::ATTR_ERRMODE) !== \PDO::ERRMODE_EXCEPTION) {
            throw new \InvalidArgumentException('Expected pdo_sqlite, pdo_pgsql or pdo_mysql in exception mode');
        }
        if ($driver === 'mysql') {
            $engine = $connection->prepare("SELECT ENGINE FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?");
            $engine->execute([$table]);
            if ($engine->fetchColumn() !== 'InnoDB') {
                throw new \InvalidArgumentException("Install $table with ENGINE=InnoDB before using the store");
            }
        }
        return $driver;
    }

    public static function check(\PDO $connection): void
    {
        if (($connection->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'mysql' && !in_array($connection->getAttribute(\PDO::ATTR_AUTOCOMMIT), [true, 1, "1"], true))
            || $connection->inTransaction() || $connection->getAttribute(\PDO::ATTR_ERRMODE) !== \PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('Storage requires a dedicated connection in exception mode');
        }
    }

    /**
     * Retry a complete, rolled-back transaction on deadlock, serialization conflict
     * or MariaDB ER_CHECKREAD. The operation must have no external effects.
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    public static function retry(string $driver, #[\SensitiveParameter] \Closure $operation): mixed
    {
        for ($attempt = 1; ; ++$attempt) {
            try {
                return $operation();
            } catch (\PDOException $failure) {
                $changed = $driver === 'mysql' && ($failure->errorInfo[1] ?? null) === 1020;
                if ($attempt >= 4 || (!$changed && !in_array($failure->getCode(), ['40001', '40P01'], true))) {
                    throw $failure;
                }
            }
        }
    }

    /**
     * Commit when the operation returns. Roll back and rethrow when it throws.
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    public static function transaction(\PDO $connection, #[\SensitiveParameter] \Closure $operation): mixed
    {
        $connection->beginTransaction();
        try {
            $result = $operation();
            $connection->commit();
            return $result;
        } catch (\Throwable $error) {
            if ($connection->inTransaction()) {
                $connection->rollBack();
            }
            throw $error;
        }
    }

    /** @return list<string> */
    public static function columns(\PDO $db, string $table): array
    {
        $driver = $db->getAttribute(\PDO::ATTR_DRIVER_NAME);
        if ($driver === 'sqlite') {
            $query = $db->prepare('SELECT name FROM pragma_table_info(?)');
        } else {
            $schema = $driver === 'mysql' ? 'DATABASE()' : 'current_schema()';
            $query = $db->prepare("SELECT column_name FROM information_schema.columns WHERE table_schema = $schema AND table_name = ?");
        }
        $query->execute([$table]);
        $columns = [];
        foreach ($query->fetchAll(\PDO::FETCH_COLUMN) as $column) {
            if (!is_string($column)) {
                throw new \UnexpectedValueException('Invalid schema column');
            }
            $columns[] = $column;
        }
        return $columns;
    }

    public static function deadline(\DateTimeImmutable $time): int
    {
        return self::ms($time) + ((int) $time->format('u') % 1000 === 0 ? 0 : 1);
    }

    public static function ms(\DateTimeImmutable $time): int
    {
        return $time->getTimestamp() * 1000 + (int) $time->format('v');
    }


    public static function instant(int $milliseconds): \DateTimeImmutable
    {
        $seconds = intdiv($milliseconds, 1000);
        $part = $milliseconds % 1000;
        if ($part < 0) {
            --$seconds;
            $part += 1000;
        }
        $value = \DateTimeImmutable::createFromFormat('U.v', sprintf('%d.%03d', $seconds, $part));
        return $value !== false ? $value : throw new \UnexpectedValueException('Invalid millisecond timestamp');
    }
}
