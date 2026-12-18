<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** Durable verification codes with per-pair serialization. Install schema/otp.sql first. */
final readonly class PdoOtpStore implements OtpStoreInterface
{
    private string $driver;
    private const string TIME = 'Y-m-d\TH:i:s.uP';

    /** Open a dedicated transactional connection. */
    public function __construct(private \PDO $db)
    {
        $this->driver = Database::driver($db, 'udibo_otp');
        Database::driver($db, 'udibo_otp_pairs');
    }

    private static function pair(string $email, string $purpose): string
    {
        return hash('sha256', json_encode([$email, $purpose], JSON_THROW_ON_ERROR));
    }

    private static function micros(\DateTimeImmutable $time): int
    {
        return $time->getTimestamp() * 1000000 + (int) $time->format('u');
    }

    /** Insert in a stable order independent of the issuer's clock. */
    public function create(#[\SensitiveParameter] OtpRecord $record): void
    {
        $pair = self::pair($record->email, $record->purpose);
        $payload = json_encode([
            $record->id, $record->email, $record->purpose, $record->codeHash->expose(),
            $record->expiresAt->format(self::TIME), $record->maxAttempts, $record->createdAt->format(self::TIME), $record->subject,
        ], JSON_THROW_ON_ERROR);
        $this->withPair($pair, function () use ($record, $pair, $payload): void {
            $write = $this->db->prepare('INSERT INTO udibo_otp (id_key, pair_key, sequence_no, issued_us, attempts, active, payload)
                SELECT ?, pair_key, sequence_no, ?, ?, 1, ? FROM udibo_otp_pairs WHERE pair_key = ?');
            $write->execute([hash('sha256', $record->id), self::micros($record->createdAt), $record->attempts, $payload, $pair]);
            if ($write->rowCount() !== 1) {
                throw new \RuntimeException('One-time code was not persisted');
            }
        });
    }

    /** Select the last delivery among the greatest issuance timestamps. */
    public function findActive(string $email, string $purpose): ?OtpRecord
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT id_key, issued_us, attempts, payload FROM udibo_otp WHERE pair_key = ? AND active = 1 ORDER BY issued_us DESC, sequence_no DESC LIMIT 1');
        $query->execute([self::pair($email, $purpose)]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        if ($row === false) {
            return null;
        }
        $data = is_string($row[3]) ? json_decode($row[3], depth: 4, flags: JSON_THROW_ON_ERROR) : null;
        if (!is_array($data) || !in_array(count($data), [7, 8], true) || !is_string($data[0]) || hash('sha256', $data[0]) !== $row[0]
            || $data[1] !== $email || $data[2] !== $purpose || !is_string($data[3]) || !is_string($data[4]) || !is_int($data[5]) || !is_string($data[6])) {
            throw new \UnexpectedValueException('Inconsistent verification code');
        }
        $subject = $data[7] ?? null;
        if ($subject !== null && !is_string($subject)) {
            throw new \UnexpectedValueException('Inconsistent verification code subject');
        }
        $created = StoredToken::time($data[6]);
        $expiry = StoredToken::time($data[4]);
        if ($created === null || $expiry === null || self::micros($created) !== self::integer($row[1])) {
            throw new \UnexpectedValueException('Inconsistent code lifetime');
        }
        return new OtpRecord($data[0], $email, $purpose, new Secret($data[3]), $expiry, self::integer($row[2]), $data[5], $created, $subject);
    }

    private static function integer(mixed $value): int
    {
        if (is_int($value) || (is_string($value) && (string) (int) $value === $value)) {
            return (int) $value;
        }
        throw new \UnexpectedValueException('Invalid stored integer');
    }

    /** Increment under a write lock, retaining each caller's own assigned count. */
    public function recordAttempt(string $id): int
    {
        $key = hash('sha256', $id);
        Database::check($this->db);
        $this->db->beginTransaction();
        try {
            $update = $this->db->prepare('UPDATE udibo_otp SET attempts = attempts + 1 WHERE id_key = ?');
            $update->execute([$key]);
            $query = $this->db->prepare('SELECT attempts FROM udibo_otp WHERE id_key = ?');
            $query->execute([$key]);
            $value = $query->fetchColumn();
            if ($value !== false && $update->rowCount() !== 1) {
                throw new \RuntimeException('Attempt was not counted');
            }
            $count = $value === false ? 0 : self::integer($value);
            $this->db->commit();
            return $count;
        } catch (\Throwable $error) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $error;
        }
    }

    /** Claim a live code and retire its predecessors without affecting a newer delivery. */
    public function consume(string $id, ?string $subject = null): bool
    {
        Database::check($this->db);
        $key = hash('sha256', $id);
        $query = $this->db->prepare('SELECT pair_key FROM udibo_otp WHERE id_key = ? AND active = 1');
        $query->execute([$key]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        $query->closeCursor();
        if ($row === false) {
            return false;
        }
        if (!is_string($row[0])) {
            throw new \UnexpectedValueException('Invalid code pair');
        }
        $pair = $row[0];
        return $this->withPair($pair, function () use ($key, $pair, $subject): bool {
            $read = $this->db->prepare('SELECT issued_us, payload FROM udibo_otp WHERE id_key = ? AND pair_key = ? AND active = 1');
            $read->execute([$key, $pair]);
            $current = $read->fetch(\PDO::FETCH_NUM);
            $read->closeCursor();
            if ($current === false) {
                return false;
            }
            if (!isset($current[1]) || !is_string($current[1])) {
                throw new \UnexpectedValueException('Inconsistent verification code');
            }
            $data = json_decode($current[1], depth: 4, flags: JSON_THROW_ON_ERROR);
            if (!is_array($data) || !in_array(count($data), [7, 8], true)) {
                throw new \UnexpectedValueException('Inconsistent verification code');
            }
            $storedSubject = $data[7] ?? null;
            if (($storedSubject !== null && !is_string($storedSubject)) || $storedSubject !== $subject) {
                return false;
            }
            $issued = self::integer($current[0]);
            $claim = $this->db->prepare('UPDATE udibo_otp SET active = 0 WHERE id_key = ? AND pair_key = ? AND issued_us = ? AND active = 1');
            $claim->execute([$key, $pair, $issued]);
            if ($claim->rowCount() !== 1) {
                return false;
            }
            $this->retire($pair, $issued);
            return true;
        });
    }

    /** Withdraw one delivery, leaving all others alone. */
    public function invalidateById(string $id): void
    {
        Database::check($this->db);
        $this->db->prepare('UPDATE udibo_otp SET active = 0 WHERE id_key = ?')->execute([hash('sha256', $id)]);
    }

    /** Withdraw the entire email and purpose pair. */
    public function invalidate(string $email, string $purpose): void
    {
        $pair = self::pair($email, $purpose);
        $this->withPair($pair, function () use ($pair): void {
            $this->retire($pair, PHP_INT_MAX);
        });
    }

    private function retire(string $pair, int $through): void
    {
        $where = 'pair_key = ? AND active = 1 AND issued_us <= ?';
        $this->db->prepare("UPDATE udibo_otp SET active = 0 WHERE $where")->execute([$pair, $through]);
        $remaining = $this->db->prepare("SELECT 1 FROM udibo_otp WHERE $where LIMIT 1");
        $remaining->execute([$pair, $through]);
        if ($remaining->fetchColumn() !== false) {
            throw new \RuntimeException('Earlier code was not retired');
        }
    }

    /**
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    private function withPair(string $pair, #[\SensitiveParameter] \Closure $operation): mixed
    {
        Database::check($this->db);
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE sequence_no = sequence_no + 1'
            : 'ON CONFLICT(pair_key) DO UPDATE SET sequence_no = udibo_otp_pairs.sequence_no + 1';
        $this->db->beginTransaction();
        try {
            $this->db->prepare("INSERT INTO udibo_otp_pairs (pair_key, sequence_no) VALUES (?, 1) $conflict")->execute([$pair]);
            $result = $operation();
            $this->db->commit();
            return $result;
        } catch (\Throwable $error) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $error;
        }
    }
}
