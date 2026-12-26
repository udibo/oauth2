<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;

/** Application-driven cleanup on a dedicated connection. No timer is installed. */
final class PdoMaintenance
{
    private const TABLES = [
        'udibo_codes' => ['code_hash', 'expires_ms', 'expiry'],
        'udibo_devices' => ['device_hash', 'expires_ms', 'expiresAt'],
        'udibo_tokens' => ['access_hash', 'access_expires_ms', 'accessExpiry'],
        'udibo_identity_sessions' => ['session_key', 'ends_ms', null],
        'udibo_flow_tokens' => ['token_key', 'expires_ms', null],
        'udibo_challenges' => ['slot', 'until_ms', null],
    ];

    /** @var array<string,string> */
    private array $after = [];
    private readonly string $driver;

    /** Use the same clock as the stores. Install the relevant schemas first. */
    public function __construct(private readonly \PDO $db, private readonly ClockInterface $clock)
    {
        Database::check($db);
        $driver = $db->getAttribute(\PDO::ATTR_DRIVER_NAME);
        if (!in_array($driver, ['pgsql', 'mysql', 'sqlite'], true)) {
            throw new \InvalidArgumentException('Unsupported maintenance driver');
        }
        $this->driver = $driver;
    }

    /** Add nullable deadlines and indexes to installed tables. Run outside transactions. */
    public function migrate(): void
    {
        Database::check($this->db);
        foreach (self::TABLES as $table => [$key, $expiry]) {
            $columns = Database::columns($this->db, $table);
            if ($columns === []) {
                continue;
            }
            Database::driver($this->db, $table);
            $mysql = $this->driver === 'mysql';
            if (!in_array($expiry, $columns, true)) {
                $suffix = $mysql ? ', ALGORITHM=INSTANT' : '';
                $this->db->exec("ALTER TABLE $table ADD COLUMN $expiry BIGINT NULL$suffix");
            }
            if ($table === 'udibo_tokens' && !in_array('parent_hash', $columns, true)) {
                $suffix = $mysql ? ', ALGORITHM=INSTANT' : '';
                $this->db->exec("ALTER TABLE $table ADD COLUMN parent_hash CHAR(64) NULL$suffix");
            }
            $this->index($table, $table . '_expiry', "$expiry, $key");
            if ($table === 'udibo_tokens') {
                $this->index($table, 'udibo_by_parent', 'parent_hash');
            }
        }
    }

    private function index(string $table, string $index, string $fields): void
    {
        $mysql = $this->driver === 'mysql';
        if ($mysql) {
            if (!$this->exists("SHOW INDEX FROM $table WHERE Key_name = '$index'")) {
                $this->db->exec("ALTER TABLE $table ADD INDEX $index ($fields), ALGORITHM=INPLACE, LOCK=NONE");
            }
        } else {
            $online = $this->driver === 'pgsql' ? ' CONCURRENTLY' : '';
            if ($online !== '' && $this->exists("SELECT 1 FROM pg_index WHERE indexrelid = to_regclass('$index') AND NOT indisvalid")) {
                $this->db->exec("DROP INDEX CONCURRENTLY $index");
            }
            $this->db->exec("CREATE INDEX$online IF NOT EXISTS $index ON $table ($fields)");
        }
    }

    /** Visit at most limit legacy rows. Repeat on this instance until zero. Restarting skips committed deadlines. */
    public function backfill(int $limit): int
    {
        $this->check($limit);
        $visited = 0;
        foreach (self::TABLES as $table => [$key, $expiry, $field]) {
            if ($field === null || !$this->installed($table, $expiry)) {
                continue;
            }
            $remaining = $limit - $visited;
            $unchecked = $table === 'udibo_tokens' ? ' AND parent_hash IS NULL' : '';
            $mark = $table === 'udibo_tokens' ? ', parent_hash = ?' : '';
            $read = $this->db->prepare("SELECT $key, payload FROM $table WHERE $expiry IS NULL$unchecked AND $key > ? ORDER BY $key LIMIT $remaining");
            $read->execute([$this->after[$table] ?? '']);
            $rows = $read->fetchAll(\PDO::FETCH_NUM);
            if ($rows === []) {
                continue;
            }
            $update = $this->db->prepare("UPDATE $table SET $expiry = ?$mark WHERE $key = ? AND $expiry IS NULL$unchecked AND payload = ?");
            $this->db->beginTransaction();
            try {
                $last = '';
                foreach ($rows as $row) {
                    if (!is_array($row) || !is_string($row[0] ?? null) || !is_string($row[1] ?? null)) {
                        throw new \UnexpectedValueException('Malformed maintenance row');
                    }
                    [$id, $payload] = $row;
                    $last = $id;
                    $data = json_decode($payload, true, flags: JSON_THROW_ON_ERROR);
                    if (!is_array($data) || (isset($data[$field]) && !is_string($data[$field]))) {
                        throw new \UnexpectedValueException('Malformed maintenance deadline');
                    }
                    $time = StoredToken::time($data[$field] ?? null);
                    if ($time === null && $table !== 'udibo_tokens') {
                        throw new \UnexpectedValueException('Missing grant deadline');
                    }
                    $values = [$time === null ? null : Database::deadline($time)];
                    if ($table === 'udibo_tokens') {
                        // NULL means uninspected. An empty digest marks a root.
                        $values[] = StoredToken::decode($payload)->exchangedFrom ?? '';
                    }
                    $update->execute([...$values, $id, $payload]);
                }
                $this->db->commit();
            } catch (\Throwable $failure) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                throw $failure;
            }
            $this->after[$table] = $last;
            $visited += count($rows);
            if ($visited === $limit) {
                break;
            }
        }
        return $visited;
    }

    /** Delete at most limit expired rows and return the count. Keep every refresh credential and family. */
    public function pruneExpired(int $limit): int
    {
        $this->check($limit);
        $now = Database::ms($this->clock->now());
        $removed = 0;
        foreach (self::TABLES as $table => [$key, $expiry]) {
            if (!$this->installed($table, $expiry)) {
                continue;
            }
            // Existing link and session timestamps may have been rounded down.
            $leaf = '';
            $where = "$table.$expiry < ?";
            if ($table === 'udibo_tokens') {
                // Even a child without a deadline can depend on an expired ancestor.
                if ($this->exists('SELECT 1 FROM udibo_tokens WHERE parent_hash IS NULL LIMIT 1')) {
                    continue;
                }
                $where .= ' AND udibo_tokens.refresh_hash IS NULL AND udibo_tokens.family_key IS NULL AND udibo_tokens.rotated_at IS NULL';
                $leaf = ' AND NOT EXISTS (SELECT 1 FROM udibo_tokens child WHERE child.parent_hash = udibo_tokens.access_hash) AND NOT EXISTS (SELECT 1 FROM udibo_tokens legacy WHERE legacy.parent_hash IS NULL)';
            }
            $remaining = $limit - $removed;
            $select = $this->db->prepare("SELECT $key FROM $table WHERE $where$leaf ORDER BY $expiry, $key LIMIT $remaining");
            $select->execute([$now]);
            $ids = $select->fetchAll(\PDO::FETCH_COLUMN);
            if ($ids === []) {
                continue;
            }
            $placeholders = implode(',', array_fill(0, count($ids), '?'));
            $sql = "DELETE FROM $table WHERE $key IN ($placeholders) AND $where$leaf";
            if ($leaf !== '' && $this->driver === 'mysql') {
                $sql = "DELETE udibo_tokens FROM udibo_tokens LEFT JOIN udibo_tokens child ON child.parent_hash = udibo_tokens.access_hash LEFT JOIN udibo_tokens legacy ON legacy.parent_hash IS NULL WHERE legacy.access_hash IS NULL AND udibo_tokens.access_hash IN ($placeholders) AND $where AND child.access_hash IS NULL";
            }
            $delete = $this->db->prepare($sql);
            $delete->execute([...$ids, $now]);
            $removed += $delete->rowCount();
            if ($removed === $limit) {
                break;
            }
        }
        return $removed;
    }

    private function exists(string $sql): bool
    {
        $query = $this->db->prepare($sql);
        $query->execute();
        return $query->fetchColumn() !== false;
    }

    private function installed(string $table, string $expiry): bool
    {
        $columns = Database::columns($this->db, $table);
        if ($columns === []) {
            return false;
        }
        if (!in_array($expiry, $columns, true)) {
            throw new \LogicException("Run PdoMaintenance::migrate before maintaining $table");
        }
        Database::driver($this->db, $table);
        return true;
    }

    private function check(int $limit): void
    {
        Database::check($this->db);
        if ($limit < 1 || $limit > 10000) {
            throw new \InvalidArgumentException('Batch size must be between 1 and 10000');
        }
    }
}
