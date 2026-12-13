<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Durable WebAuthn credentials for workers sharing schema/passkeys.sql. */
final readonly class PdoPasskeyStore implements PasskeyStoreInterface
{
    private string $driver;
    private const string TIME = 'Y-m-d\TH:i:s.uP';

    /** Use a dedicated transactional connection. */
    public function __construct(private \PDO $db)
    {
        $this->driver = Database::driver($db, 'udibo_passkeys');
        Database::driver($db, 'udibo_passkey_owners');
    }

    /** @return list<Passkey> Owner's credentials oldest first by createdAt, breaking ties by registration order. Filter by relying party when supplied. */
    public function listPasskeys(string $userId, ?string $rpId = null): array
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT * FROM udibo_passkeys WHERE owner_key = ? ORDER BY sequence_no');
        $query->execute([hash('sha256', $userId)]);
        $keys = [];
        while (($row = $query->fetch(\PDO::FETCH_ASSOC)) !== false) {
            $key = self::decode($row);
            if ($rpId === null || $rpId === $key->rpId) {
                $keys[] = $key;
            }
        }
        usort($keys, static fn(Passkey $a, Passkey $b): int => $a->createdAt <=> $b->createdAt);
        return $keys;
    }

    /** Look up a credential across all owners and relying parties. */
    public function findPasskey(string $credentialId): ?Passkey
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT * FROM udibo_passkeys WHERE credential_key = ?');
        $query->execute([hash('sha256', $credentialId)]);
        $row = $query->fetch(\PDO::FETCH_ASSOC);
        return $row === false ? null : self::decode($row);
    }

    private static function decode(mixed $row): Passkey
    {
        if (!is_array($row) || !is_string($row['payload']) || !is_string($row['label'])
            || ($row['last_used'] !== null && !is_string($row['last_used']))) {
            throw new \UnexpectedValueException('Invalid credential row');
        }
        $data = json_decode($row['payload'], depth: 4, flags: JSON_THROW_ON_ERROR);
        $count = filter_var($row['sign_count'], FILTER_VALIDATE_INT);
        $backup = filter_var($row['backed_up'], FILTER_VALIDATE_INT);
        $name = json_decode($row['label'], depth: 2, flags: JSON_THROW_ON_ERROR);
        if (!is_array($data) || count($data) !== 8 || !is_string($data[0]) || !is_string($data[1])
            || !is_string($data[2]) || !is_string($data[3]) || !is_array($data[4]) || !is_string($data[5])
            || !is_bool($data[6]) || !is_string($data[7]) || !is_string($name) || !is_int($count)
            || !in_array($backup, [0, 1], true) || hash('sha256', $data[0]) !== $row['credential_key']
            || hash('sha256', $data[1]) !== $row['owner_key']) {
            throw new \UnexpectedValueException('Invalid passkey metadata');
        }
        $key = base64_decode($data[3], true);
        $transports = [];
        foreach ($data[4] as $hint) {
            $transports[] = is_string($hint) ? $hint : throw new \UnexpectedValueException('Invalid transport');
        }
        return new Passkey(
            $data[0],
            $data[1],
            $data[2],
            $key !== false ? $key : throw new \UnexpectedValueException('Invalid public key'),
            $count,
            $transports,
            $data[5],
            $data[6],
            $backup === 1,
            $name,
            StoredToken::time($data[7]) ?? throw new \UnexpectedValueException('Missing registration time'),
            StoredToken::time($row['last_used']),
        );
    }

    private function encode(mixed $value): string
    {
        $json = json_encode($value, JSON_THROW_ON_ERROR);
        if ($this->driver === 'mysql' && strlen($json) > 65535) {
            throw new \LengthException('Passkey data exceeds MySQL TEXT capacity');
        }
        return $json;
    }

    /** Serialize registrations per owner and enforce global uniqueness with a primary key. */
    public function addPasskey(Passkey $passkey, int $limit): PasskeyAddResult
    {
        return Database::retry($this->driver, fn() => $this->register($passkey, $limit));
    }

    private function register(Passkey $passkey, int $limit): PasskeyAddResult
    {
        Database::check($this->db);
        $id = hash('sha256', $passkey->credentialId);
        $owner = hash('sha256', $passkey->userId);
        $payload = $this->encode([
            $passkey->credentialId, $passkey->userId, $passkey->rpId, base64_encode($passkey->publicKey),
            $passkey->transports, $passkey->aaguid, $passkey->multiDevice, $passkey->createdAt->format(self::TIME),
        ]);
        $lock = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE sequence_no = sequence_no + 1'
            : 'ON CONFLICT(owner_key) DO UPDATE SET sequence_no = udibo_passkey_owners.sequence_no + 1';
        $this->db->beginTransaction();
        try {
            $this->db->prepare("INSERT INTO udibo_passkey_owners (owner_key, sequence_no) VALUES (?, 1) $lock")->execute([$owner]);
            $duplicate = $this->db->prepare('SELECT 1 FROM udibo_passkeys WHERE credential_key = ?');
            $duplicate->execute([$id]);
            $exists = $duplicate->fetchColumn() !== false;
            $duplicate->closeCursor();
            if ($exists) {
                $this->db->rollBack();
                return PasskeyAddResult::Duplicate;
            }
            $count = $this->db->prepare('SELECT COUNT(*) FROM udibo_passkeys WHERE owner_key = ?');
            $count->execute([$owner]);
            $held = $count->fetchColumn();
            $count->closeCursor();
            if (!is_numeric($held)) {
                throw new \RuntimeException('Missing passkey count');
            }
            if ((int) $held >= $limit) {
                $this->db->rollBack();
                return PasskeyAddResult::LimitReached;
            }
            $insert = $this->db->prepare('INSERT INTO udibo_passkeys
                (credential_key, owner_key, sequence_no, payload, sign_count, backed_up, label, last_used, revision)
                SELECT ?, owner_key, sequence_no, ?, ?, ?, ?, ?, 0 FROM udibo_passkey_owners WHERE owner_key = ?');
            $insert->execute([$id, $payload, $passkey->signCount, (int) $passkey->backedUp, $this->encode($passkey->name), $passkey->lastUsedAt?->format(self::TIME), $owner]);
            if ($insert->rowCount() !== 1) {
                throw new \RuntimeException('Registration was not persisted');
            }
            $this->db->commit();
            return PasskeyAddResult::Added;
        } catch (\Throwable $error) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            // Concurrent owners can both observe an absent credential before insertion.
            if ($error instanceof \PDOException && in_array($error->getCode(), ['23505', '23000'], true)
                && $this->findPasskey($passkey->credentialId) !== null) {
                return PasskeyAddResult::Duplicate;
            }
            throw $error;
        }
    }

    /** Compare and set the signature count even when the authenticator always reports zero. */
    public function recordUse(string $credentialId, PasskeyUse $use): bool
    {
        Database::check($this->db);
        $query = $this->db->prepare('UPDATE udibo_passkeys SET sign_count = ?, backed_up = ?, last_used = ?, revision = revision + 1
            WHERE credential_key = ? AND sign_count = ?');
        $query->execute([$use->signCount, (int) $use->backedUp, $use->usedAt->format(self::TIME), hash('sha256', $credentialId), $use->previousSignCount]);
        return $query->rowCount() === 1;
    }

    /** Change the display label only for the owning user. */
    public function renamePasskey(string $userId, string $credentialId, string $name): bool
    {
        Database::check($this->db);
        $query = $this->db->prepare('UPDATE udibo_passkeys SET label = ?, revision = revision + 1 WHERE owner_key = ? AND credential_key = ?');
        $query->execute([$this->encode($name), hash('sha256', $userId), hash('sha256', $credentialId)]);
        return $query->rowCount() === 1;
    }

    /** Remove the credential only for the owning user. */
    public function removePasskey(string $userId, string $credentialId): bool
    {
        Database::check($this->db);
        $query = $this->db->prepare('DELETE FROM udibo_passkeys WHERE owner_key = ? AND credential_key = ?');
        $query->execute([hash('sha256', $userId), hash('sha256', $credentialId)]);
        return $query->rowCount() === 1;
    }
}
