<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** Per-user encrypted MFA storage for independent workers using schema/mfa.sql. */
final readonly class PdoMfaStore implements MfaStoreInterface
{
    use MfaOperations;

    private string $driver;
    private \Random\Randomizer $random;

    /** Share a dedicated 32-byte encryption key across workers. Each needs its own connection. */
    public function __construct(
        private \PDO $db,
        #[\SensitiveParameter]
        private Secret $key,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        if (strlen($key->expose()) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new \InvalidArgumentException('Expected a 32-byte MFA encryption key');
        }
        $this->driver = Database::driver($db, 'udibo_mfa');
        $this->random = new \Random\Randomizer($engine);
    }

    private function read(string $userId): MfaAccount
    {
        Database::check($this->db);
        return $this->load(hash('sha256', $userId)) ?? new MfaAccount();
    }

    private function seal(string $id, #[\SensitiveParameter] MfaAccount $account): string
    {
        $record = $account->record;
        $plain = json_encode([
            $record?->secretBase32?->expose(), $record?->lastStep, $record?->pendingSecretBase32?->expose(),
            array_map(static fn(Secret $hash) => base64_encode($hash->expose()), $account->hashes),
        ], JSON_THROW_ON_ERROR);
        $nonce = $this->random->getBytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, 'mfa:v1:' . $id, $nonce, $this->key->expose()));
    }

    private function load(string $id): ?MfaAccount
    {
        $query = $this->db->prepare('SELECT payload FROM udibo_mfa WHERE user_key = ?');
        $query->execute([$id]);
        $value = $query->fetchColumn();
        if ($value === false) {
            return null;
        }
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $bytes = is_string($value) ? base64_decode($value, true) : false;
        if ($bytes === false || strlen($bytes) < $n + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            throw new \UnexpectedValueException('Invalid MFA ciphertext');
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($bytes, $n), 'mfa:v1:' . $id, substr($bytes, 0, $n), $this->key->expose());
        if ($plain === false) {
            throw new \UnexpectedValueException('MFA authentication failed');
        }
        $data = json_decode($plain, depth: 4, flags: JSON_THROW_ON_ERROR);
        if (!is_array($data) || count($data) !== 4 || !is_array($data[3])
            || ($data[0] !== null && !is_string($data[0])) || ($data[1] !== null && !is_int($data[1]))
            || ($data[2] !== null && !is_string($data[2]))) {
            throw new \UnexpectedValueException('Invalid MFA record');
        }
        $account = new MfaAccount();
        if ($data[0] !== null || $data[2] !== null) {
            $account->record = new MfaTotpRecord($data[0] === null ? null : new Secret($data[0]), $data[1], $data[2] === null ? null : new Secret($data[2]));
        }
        foreach ($data[3] as $digest) {
            $raw = is_string($digest) ? base64_decode($digest, true) : false;
            if ($raw === false || $raw === '') {
                throw new \UnexpectedValueException('Invalid MFA digest');
            }
            $account->hashes[] = new Secret($raw);
        }
        return $account;
    }

    /** @param \Closure(MfaAccount):bool $operation */
    private function change(string $userId, #[\SensitiveParameter] \Closure $operation): bool
    {
        Database::check($this->db);
        $id = hash('sha256', $userId);
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE user_key = user_key'
            : 'ON CONFLICT(user_key) DO UPDATE SET user_key = udibo_mfa.user_key';
        $this->db->beginTransaction();
        try {
            // Take the write lock even on first enrollment, before reading any snapshot.
            $this->db->prepare("INSERT INTO udibo_mfa (user_key, payload) VALUES (?, ?) $conflict")
                ->execute([$id, $this->seal($id, new MfaAccount())]);
            $account = $this->load($id) ?? throw new \RuntimeException('MFA lock failed');
            if (!$operation($account)) {
                $this->db->rollBack();
                return false;
            }
            if ($account->record === null && $account->hashes === []) {
                $write = $this->db->prepare('DELETE FROM udibo_mfa WHERE user_key = ?');
                $write->execute([$id]);
            } else {
                $write = $this->db->prepare('UPDATE udibo_mfa SET payload = ? WHERE user_key = ?');
                $payload = $this->seal($id, $account);
                if ($this->driver === 'mysql' && strlen($payload) > 65535) {
                    throw new \LengthException('Encrypted MFA data exceeds MySQL TEXT capacity');
                }
                $write->execute([$payload, $id]);
            }
            if ($write->rowCount() !== 1) {
                throw new \RuntimeException('MFA update failed');
            }
            $this->db->commit();
            return true;
        } catch (\Throwable $error) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $error;
        }
    }
}
