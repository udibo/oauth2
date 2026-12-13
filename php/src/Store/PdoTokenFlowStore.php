<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{SealKey, Secret};

/** Encrypted link storage with serialized replacement per purpose and subject. Install schema/token-flows.sql. */
final readonly class PdoTokenFlowStore implements TokenFlowStoreInterface
{
    private const string TIME = 'Y-m-d\TH:i:s.uP';
    private string $driver;
    private SealKey $sealer;

    /** Bind a dedicated transactional connection and a shared 32-byte storage key. */
    public function __construct(
        private \PDO $db,
        #[\SensitiveParameter]
        Secret $key,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if (strlen($key->expose()) !== 32) {
            throw new \InvalidArgumentException('Expected a 32-byte link storage key');
        }
        $this->driver = Database::driver($db, 'udibo_flow_tokens');
        Database::driver($db, 'udibo_flow_pairs');
        $this->sealer = new SealKey($key, 'udibo:identity:token-flow:v1', new \Random\Randomizer($engine));
    }

    private static function pair(string $purpose, string $subject): string
    {
        return hash('sha256', json_encode([$purpose, $subject], JSON_THROW_ON_ERROR));
    }

    /** Store a digest and sealed metadata, leaving other links in place. */
    public function save(#[\SensitiveParameter] TokenFlowRecord $record): void
    {
        $this->write($record->purpose, $record->subject, $record, false);
    }

    /** Read pending, expired and consumed records. Verify the digest and group binding. */
    public function get(string $tokenHash): ?TokenFlowRecord
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT pair_key, payload, consumed_at FROM udibo_flow_tokens WHERE token_key = ?');
        $query->execute([hash('sha256', $tokenHash)]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        if ($row === false) {
            return null;
        }
        $plain = is_string($row[1]) ? $this->sealer->unseal($row[1]) : null;
        $data = $plain === null ? null : json_decode($plain, flags: JSON_THROW_ON_ERROR);
        if (!is_array($data) || count($data) !== 6 || $data[0] !== $tokenHash || !is_string($data[1]) || !is_string($data[2])
            || self::pair($data[1], $data[2]) !== $row[0] || !is_string($data[3]) || !is_string($data[4])
            || ($data[5] !== null && !$data[5] instanceof \stdClass) || ($row[2] !== null && !is_string($row[2]))) {
            throw new \UnexpectedValueException('Invalid link record');
        }
        return new TokenFlowRecord(
            $tokenHash,
            $data[1],
            $data[2],
            StoredToken::time($data[3]) ?? throw new \UnexpectedValueException('Missing link expiry'),
            StoredToken::time($data[4]) ?? throw new \UnexpectedValueException('Missing link creation time'),
            $data[5],
            StoredToken::time($row[2]),
        );
    }

    /** Stamp the first claim with a conditional update. */
    public function markConsumed(string $tokenHash, \DateTimeImmutable $consumedAt): bool
    {
        Database::check($this->db);
        return Database::retry($this->driver, function () use ($tokenHash, $consumedAt): bool {
            $query = $this->db->prepare('UPDATE udibo_flow_tokens SET consumed_at = ? WHERE token_key = ? AND consumed_at IS NULL');
            $query->execute([$consumedAt->format(self::TIME), hash('sha256', $tokenHash)]);
            return $query->rowCount() === 1;
        });
    }

    /** Delete all pending links for a purpose and subject. */
    public function deleteBySubject(string $purpose, string $subject): void
    {
        $this->write($purpose, $subject, null, true);
    }

    /** Lock the pair before invalidating pending links and inserting the new one. */
    public function replacePending(#[\SensitiveParameter] TokenFlowRecord $record): void
    {
        $this->write($record->purpose, $record->subject, $record, true);
    }

    private function write(string $purpose, string $subject, #[\SensitiveParameter] ?TokenFlowRecord $record, bool $delete): void
    {
        Database::check($this->db);
        $pair = self::pair($purpose, $subject);
        $lock = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE revision = revision + 1'
            : 'ON CONFLICT(pair_key) DO UPDATE SET revision = udibo_flow_pairs.revision + 1';
        Database::retry($this->driver, function () use ($pair, $lock, $record, $delete): void {
            $this->db->beginTransaction();
            try {
                $query = $this->db->prepare("INSERT INTO udibo_flow_pairs (pair_key, revision) VALUES (?, 1) $lock");
                $query->execute([$pair]);
                if ($query->rowCount() < 1) {
                    throw new \RuntimeException('Unable to lock link group');
                }
                if ($delete) {
                    $where = 'pair_key = ? AND consumed_at IS NULL';
                    $this->db->prepare("DELETE FROM udibo_flow_tokens WHERE $where")->execute([$pair]);
                    $remaining = $this->db->prepare("SELECT 1 FROM udibo_flow_tokens WHERE $where LIMIT 1");
                    $remaining->execute([$pair]);
                    if ($remaining->fetchColumn() !== false) {
                        throw new \RuntimeException('Incomplete link invalidation');
                    }
                    $remaining->closeCursor();
                }
                if ($record !== null) {
                    $this->store($pair, $record);
                }
                $this->db->commit();
            } catch (\Throwable $error) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                throw $error;
            }
        });
    }

    private function store(string $pair, #[\SensitiveParameter] TokenFlowRecord $record): void
    {
        $payload = $this->sealer->seal(json_encode([
            $record->tokenHash, $record->purpose, $record->subject, $record->expiresAt->format(self::TIME),
            $record->createdAt->format(self::TIME), $record->data(),
        ], JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION));
        if ($this->driver === 'mysql' && strlen($payload) > 65535) {
            throw new \LengthException('Link payload exceeds MySQL TEXT capacity');
        }
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE pair_key = ?, expires_ms = ?, payload = ?, consumed_at = ?'
            : 'ON CONFLICT(token_key) DO UPDATE SET pair_key = excluded.pair_key, expires_ms = excluded.expires_ms, payload = excluded.payload, consumed_at = excluded.consumed_at';
        $query = $this->db->prepare("INSERT INTO udibo_flow_tokens (token_key, pair_key, expires_ms, payload, consumed_at) VALUES (?, ?, ?, ?, ?) $conflict");
        $values = [$pair, Database::ms($record->expiresAt), $payload, $record->consumedAt?->format(self::TIME)];
        $query->execute([hash('sha256', $record->tokenHash), ...$values, ...($this->driver === 'mysql' ? $values : [])]);
        if ($query->rowCount() < 1) {
            throw new \RuntimeException('Link was not persisted');
        }
    }
}
