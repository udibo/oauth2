<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** @internal Digests index single-row updates. The family row serializes rotations with revocations. */
final readonly class PdoTokenRows implements TokenRowsInterface
{
    private string $driver;
    /** @var array<string,bool> */
    private array $deadlines;

    public function __construct(private \PDO $db)
    {
        $this->driver = Database::driver($db, 'udibo_tokens');
        Database::driver($db, 'udibo_families');
        $this->deadlines = [
            'tokens' => in_array('parent_hash', Database::columns($db, 'udibo_tokens'), true),
            'codes' => in_array('expires_ms', Database::columns($db, 'udibo_codes'), true),
            'devices' => in_array('expires_ms', Database::columns($db, 'udibo_devices'), true),
        ];
    }

    public function atomic(#[\SensitiveParameter] \Closure $operation): mixed
    {
        // User/code revocation discovers families through their members, while
        // rotation locks a family first. A database can abort either operation
        // on a lock cycle. Retry only serialization conflicts and MariaDB's ER_CHECKREAD.
        return Database::retry($this->driver, fn() => $this->transaction($operation));
    }

    /**
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    private function transaction(#[\SensitiveParameter] \Closure $operation): mixed
    {
        Database::check($this->db);
        $this->db->beginTransaction();
        try {
            if ($this->driver === 'sqlite') {
                $this->db->exec('UPDATE udibo_tokens SET live = live WHERE 0 = 1');
            }
            $result = $operation();
            $this->db->commit();
            return $result;
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    public function matching(TokenIndex $index, string $hash): array
    {
        $lock = $this->db->inTransaction() && $this->driver !== 'sqlite' ? ' FOR UPDATE' : '';
        // InnoDB can next-key lock the gap adjoining a nullable unique
        // refresh hash. Resolve the immutable primary key without taking
        // that range lock, then lock and validate the complete parent row.
        $where = $this->driver === 'mysql' && $lock !== '' && $index === TokenIndex::Refresh
            ? 'access_hash = (SELECT access_hash FROM udibo_tokens WHERE refresh_hash = ?)'
            : "{$index->value} = ?";
        $query = $this->db->prepare("SELECT payload, live, rotated_at, access_hash, refresh_hash, family_key, user_key, code_hash FROM udibo_tokens WHERE $where$lock");
        $query->execute([$hash]);
        $rows = [];
        while (($row = $query->fetch(\PDO::FETCH_NUM)) !== false) {
            if (!is_string($row[0]) || !in_array($row[1], [1, 0, '1', '0'], true)
                || ($row[2] !== null && !is_string($row[2]))) {
                throw new \UnexpectedValueException('Invalid token row');
            }
            $token = StoredToken::decode($row[0]);
            if ($index->key($token) !== $hash || $row[3] !== $token->accessHash || $row[4] !== $token->refreshHash
                || $row[5] !== TokenIndex::Family->key($token) || $row[6] !== TokenIndex::User->key($token)
                || ($row[7] !== $token->codeHash && !($row[7] === null && (int) $row[1] === 0))) {
                throw new \UnexpectedValueException('Token index mismatch');
            }
            $rows[] = new TokenRow($token, (int) $row[1] === 1, StoredToken::time($row[2]));
        }
        return $rows;
    }

    public function insert(StoredToken $token, bool $live): void
    {
        $insert = $this->db->prepare($this->deadlines['tokens']
            ? 'INSERT INTO udibo_tokens (access_hash,refresh_hash,family_key,user_key,code_hash,live,payload,access_expires_ms,parent_hash) VALUES (?,?,?,?,?,?,?,?,?)'
            : 'INSERT INTO udibo_tokens (access_hash,refresh_hash,family_key,user_key,code_hash,live,payload) VALUES (?,?,?,?,?,?,?)');
        $values = [$token->accessHash, $token->refreshHash, TokenIndex::Family->key($token),
            TokenIndex::User->key($token), $token->codeHash, (int) $live, $token->encode()];
        if ($this->deadlines['tokens']) {
            $values[] = $token->accessExpiry === null ? null : Database::deadline($token->accessExpiry);
            $values[] = $token->exchangedFrom ?? '';
        }
        $insert->execute($values);
        if ($insert->rowCount() !== 1) {
            throw new \RuntimeException('Token was not persisted');
        }
    }

    public function retire(string $accessHash, ?\DateTimeImmutable $rotatedAt = null, ?StoredToken $linked = null): bool
    {
        $set = 'live = 0, rotated_at = ?';
        $params = [$rotatedAt?->format('Y-m-d\TH:i:s.uP')];
        if ($linked !== null) {
            $set .= ', family_key = ?, payload = ?';
            $params[] = TokenIndex::Family->key($linked);
            $params[] = $linked->encode();
        }
        $write = $this->db->prepare("UPDATE udibo_tokens SET $set WHERE access_hash = ? AND live = 1");
        $write->execute([...$params, $accessHash]);
        if ($write->rowCount() === 1) {
            return true;
        }
        if (($this->matching(TokenIndex::Access, $accessHash)[0]->live ?? false) === true) {
            throw new \RuntimeException('Token revocation was not persisted');
        }
        return false;
    }

    public function forgetCode(string $hash): void
    {
        $this->db->prepare('UPDATE udibo_tokens SET code_hash = NULL WHERE code_hash = ?')->execute([$hash]);
    }

    public function familyBlocked(string $key, bool $block = false): bool
    {
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE family_key = family_key'
            : 'ON CONFLICT(family_key) DO UPDATE SET family_key = excluded.family_key';
        $this->db->prepare("INSERT INTO udibo_families (family_key,blocked) VALUES (?,0) $conflict")->execute([$key]);
        if ($block) {
            $this->db->prepare('UPDATE udibo_families SET blocked = 1 WHERE family_key = ?')->execute([$key]);
        }
        $query = $this->db->prepare('SELECT blocked FROM udibo_families WHERE family_key = ?');
        $query->execute([$key]);
        $result = $query->fetchColumn();
        if (!in_array($result, [0, 1, '0', '1'], true) || ($block && (int) $result !== 1)) {
            throw new \RuntimeException('Missing family state');
        }
        return (int) $result === 1;
    }

    public function code(string $hash): ?string
    {
        // A plain InnoDB read may still see the row another worker deleted
        // after our transaction acquired its repeatable-read snapshot.
        $lock = $this->db->inTransaction() && $this->driver !== 'sqlite' ? ' FOR UPDATE' : '';
        $query = $this->db->prepare("SELECT payload FROM udibo_codes WHERE code_hash = ?$lock");
        $query->execute([$hash]);
        $row = $query->fetchColumn();
        if ($row === false) {
            return null;
        }
        return is_string($row) ? $row : throw new \UnexpectedValueException('Invalid authorization code data');
    }

    public function saveCode(StoredAuthorizationCode $code): void
    {
        Database::driver($this->db, 'udibo_codes');
        $write = $this->db->prepare($this->deadlines['codes']
            ? 'INSERT INTO udibo_codes (code_hash,payload,expires_ms) VALUES (?,?,?)'
            : 'INSERT INTO udibo_codes (code_hash,payload) VALUES (?,?)');
        $values = [$code->hash, $code->payload];
        if ($this->deadlines['codes']) {
            $values[] = Database::deadline($code->expiresAt);
        }
        $write->execute($values);
        if ($write->rowCount() !== 1) {
            throw new \RuntimeException('Authorization code was not saved');
        }
    }

    public function claimCode(string $hash): bool
    {
        Database::driver($this->db, 'udibo_codes');
        $write = $this->db->prepare('DELETE FROM udibo_codes WHERE code_hash = ?');
        $write->execute([$hash]);
        if ($write->rowCount() === 1) {
            return true;
        }
        if ($this->code($hash) !== null) {
            throw new \RuntimeException('Authorization code was not claimed');
        }
        return false;
    }

    public function device(string $hash, bool $byUserCode): ?StoredDevice
    {
        Database::driver($this->db, 'udibo_devices');
        $column = $byUserCode ? 'user_hash' : 'device_hash';
        $lock = $this->db->inTransaction() && $this->driver !== 'sqlite' ? ' FOR UPDATE' : '';
        $query = $this->db->prepare("SELECT device_hash, user_hash, payload FROM udibo_devices WHERE $column = ?$lock");
        $query->execute([$hash]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        if ($row === false) {
            return null;
        }
        if (!is_string($row[0]) || !is_string($row[1]) || !is_string($row[2]) || $row[$byUserCode ? 1 : 0] !== $hash) {
            throw new \UnexpectedValueException('Invalid device authorization row');
        }
        return StoredDevice::decode($row[2], $row[0], $row[1]);
    }

    public function saveDevice(StoredDevice $device, bool $update = false): void
    {
        Database::driver($this->db, 'udibo_devices');
        $values = [$payload = $device->encode(), $device->deviceHash, $device->userHash];
        if ($this->deadlines['devices']) {
            $statement = $this->db->prepare($update
                ? 'UPDATE udibo_devices SET expires_ms = ?, payload = ? WHERE device_hash = ? AND user_hash = ?'
                : 'INSERT INTO udibo_devices (expires_ms, payload, device_hash, user_hash) VALUES (?,?,?,?)');
            array_unshift($values, Database::deadline($device->expiresAt));
        } else {
            $statement = $this->db->prepare($update
                ? 'UPDATE udibo_devices SET payload = ? WHERE device_hash = ? AND user_hash = ?'
                : 'INSERT INTO udibo_devices (payload, device_hash, user_hash) VALUES (?,?,?)');
        }
        $statement->execute($values);
        if ($statement->rowCount() !== 1 && (!$update || $this->device($device->deviceHash, false)?->encode() !== $payload)) {
            throw new \RuntimeException('Device authorization was not persisted');
        }
    }

    public function claimDevice(string $hash, bool $byUserCode): bool
    {
        $record = $this->device($hash, $byUserCode);
        if ($record === null) {
            return false;
        }
        $statement = $this->db->prepare('DELETE FROM udibo_devices WHERE device_hash = ? AND user_hash = ?');
        $statement->execute([$record->deviceHash, $record->userHash]);
        if ($statement->rowCount() !== 1) {
            throw new \RuntimeException('Device authorization was not claimed');
        }
        return true;
    }
}
