<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AuthRequestRecord, Secret};

/** Encrypted pending sign-ins for workers sharing schema/auth-requests.sql. */
final readonly class PdoAuthRequestStorage implements AuthRequestStorageInterface
{
    private string $owner;
    private string $driver;
    private \Random\Randomizer $random;
    private AuthRequestLimits $limits;

    /** Use an owner ID private to this client and browser session. An OAuth client ID alone
     * would share pending sign-ins across users. Share the 32-byte storage key across workers. */
    public function __construct(
        private \PDO $db,
        private ClockInterface $clock,
        #[\SensitiveParameter]
        string $ownerId,
        #[\SensitiveParameter]
        private Secret $key,
        ?int $ttlMs = 600000,
        ?int $maxEntries = 1000,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if ($ownerId === '' || strlen($key->expose()) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new \InvalidArgumentException('Expected an owner ID and a 32-byte encryption key');
        }
        $this->random = new \Random\Randomizer($engine);
        $this->owner = hash('sha256', $ownerId);
        $this->limits = new AuthRequestLimits($ttlMs, $maxEntries);
        Database::driver($db, 'udibo_request_clients');
        $this->driver = Database::driver($db, 'udibo_requests');
    }

    /** Read an authenticated record without consuming it. */
    public function get(#[\SensitiveParameter] string $state): ?AuthRequestRecord
    {
        Database::check($this->db);
        $slot = AuthRequestLimits::slot($state);
        return $slot === null ? null : $this->read($slot);
    }

    private function read(string $slot): ?AuthRequestRecord
    {
        $statement = $this->db->prepare('SELECT payload FROM udibo_requests WHERE owner_key = ? AND slot = ?');
        $statement->execute([$this->owner, $slot]);
        $encoded = $statement->fetchColumn();
        if ($encoded === false) {
            return null;
        }
        $size = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $bytes = is_string($encoded) ? base64_decode($encoded, true) : false;
        if ($bytes === false || strlen($bytes) <= $size) {
            throw new \UnexpectedValueException('Invalid encrypted sign-in record');
        }
        $payload = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($bytes, $size),
            $this->owner . $slot,
            substr($bytes, 0, $size),
            $this->key->expose(),
        );
        if ($payload === false) {
            throw new \UnexpectedValueException('Sign-in record authentication failed');
        }
        return (new StoredAuthRequestRecord(new Secret($payload)))->restore();
    }

    /** Replace a pending state and enforce this client's age and count limits. */
    public function set(#[\SensitiveParameter] string $state, #[\SensitiveParameter] AuthRequestRecord $value): void
    {
        $slot = AuthRequestLimits::slot($state) ?? throw new \InvalidArgumentException('Expected state');
        $nonce = $this->random->getBytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $payload = base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            StoredAuthRequestRecord::fromRecord($value)->document()->expose(),
            $this->owner . $slot,
            $nonce,
            $this->key->expose(),
        ));
        $created = Database::ms($value->createdAt);
        $now = Database::ms($this->clock->now());
        $this->atomic(function () use ($slot, $created, $now, $payload): void {
            $this->remove($slot);
            if ($this->limits->ttlMs !== null) {
                $this->db->prepare('DELETE FROM udibo_requests WHERE owner_key = ? AND created_ms < ?')
                    ->execute([$this->owner, $now - $this->limits->ttlMs]);
            }
            $write = $this->db->prepare('INSERT INTO udibo_requests (owner_key, slot, created_ms, sequence_no, payload)
                SELECT owner_key, ?, ?, sequence_no, ? FROM udibo_request_clients WHERE owner_key = ?');
            $write->execute([$slot, $created, $payload, $this->owner]);
            if ($write->rowCount() !== 1) {
                throw new \RuntimeException('Sign-in record was not persisted');
            }
            $limit = $this->limits->maxEntries;
            if ($limit !== null) {
                $last = $this->db->prepare("SELECT sequence_no FROM udibo_requests WHERE owner_key = ? ORDER BY sequence_no DESC LIMIT 1 OFFSET $limit");
                $last->execute([$this->owner]);
                $threshold = $last->fetchColumn();
                $last->closeCursor();
                if ($threshold !== false) {
                    $this->db->prepare('DELETE FROM udibo_requests WHERE owner_key = ? AND sequence_no <= ?')->execute([$this->owner, $threshold]);
                }
            }
        });
    }

    /** Return the sign-in record only after its removal commits. */
    public function take(#[\SensitiveParameter] string $state): ?AuthRequestRecord
    {
        $slot = AuthRequestLimits::slot($state);
        if ($slot === null) {
            return null;
        }
        return $this->atomic(function () use ($slot): ?AuthRequestRecord {
            $value = $this->read($slot);
            if ($value !== null && !$this->remove($slot)) {
                throw new \RuntimeException('Sign-in record was not claimed');
            }
            return $value;
        });
    }

    /** Remove one state without reading its contents. */
    public function delete(#[\SensitiveParameter] string $state): void
    {
        $slot = AuthRequestLimits::slot($state);
        if ($slot !== null) {
            $this->atomic(fn() => $this->remove($slot));
        }
    }

    private function remove(string $slot): bool
    {
        $delete = $this->db->prepare('DELETE FROM udibo_requests WHERE owner_key = ? AND slot = ?');
        $delete->execute([$this->owner, $slot]);
        return $delete->rowCount() === 1;
    }

    /** Remove this client's pending sign-ins only. */
    public function clear(): void
    {
        $this->atomic(fn() => $this->db->prepare('DELETE FROM udibo_requests WHERE owner_key = ?')->execute([$this->owner]));
    }

    /**
     * The upsert locks one client and assigns insertion order independently of wall time.
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    private function atomic(#[\SensitiveParameter] \Closure $operation): mixed
    {
        Database::check($this->db);
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE sequence_no = sequence_no + 1'
            : 'ON CONFLICT(owner_key) DO UPDATE SET sequence_no = udibo_request_clients.sequence_no + 1';
        $this->db->beginTransaction();
        try {
            $this->db->prepare("INSERT INTO udibo_request_clients (owner_key, sequence_no) VALUES (?, 1) $conflict")->execute([$this->owner]);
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
