<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Identity\{IdentityError, IdentityErrorCode, IdentityUser, PasswordCredential};
use Udibo\OAuth2\Secret;

/** Durable accounts with credential resets spanning identity-users.sql and identity-sessions.sql. */
final class PdoIdentityUserStore extends ReferenceIdentityUserStore
{
    private readonly string $driver;
    private readonly StoredIdentityCredential $codec;

    /** Connect to the primary on a dedicated handle. Share a dedicated 32-byte key across workers. */
    public function __construct(
        private readonly \PDO $db,
        private readonly ClockInterface $clock,
        #[\SensitiveParameter]
        Secret $key,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        parent::__construct($engine);
        $this->driver = Database::driver($db, 'udibo_identity_users');
        Database::driver($db, 'udibo_identity_keys');
        Database::driver($db, 'udibo_identity_sessions');
        $this->codec = new StoredIdentityCredential($key, $engine, $this->driver);
    }

    /**
     * @template T
     * @param \Closure():T $operation
     * @return T
     */
    private function atomic(#[\SensitiveParameter] \Closure $operation): mixed
    {
        Database::check($this->db);
        return Database::retry($this->driver, function () use ($operation): mixed {
            $this->db->beginTransaction();
            try {
                $result = $operation();
                if ($result === false) {
                    $this->db->rollBack();
                } else {
                    $this->db->commit();
                }
                return $result;
            } catch (\Throwable $error) {
                if ($this->db->inTransaction()) {
                    $this->db->rollBack();
                }
                throw $error;
            }
        });
    }

    private function profile(IdentityUser $user): string
    {
        $json = json_encode([$user->id(), $user->login, $user->email, $user->emailVerified], JSON_THROW_ON_ERROR);
        if ($this->driver === 'mysql' && strlen($json) > 65535) {
            throw new \LengthException('Profile exceeds MySQL TEXT capacity');
        }
        return $json;
    }

    private static function decode(mixed $row): ?IdentityUser
    {
        if ($row === false) {
            return null;
        }
        $data = is_array($row) && is_string($row[1]) ? json_decode($row[1], depth: 3, flags: JSON_THROW_ON_ERROR) : null;
        if (!is_array($row) || !is_array($data) || count($data) !== 4 || !is_string($data[0]) || hash('sha256', $data[0]) !== $row[0]
            || ($data[1] !== null && !is_string($data[1])) || ($data[2] !== null && !is_string($data[2])) || !is_bool($data[3])) {
            throw new \UnexpectedValueException('Invalid identity profile');
        }
        return new IdentityUser($data[0], $data[1], $data[2], $data[3]);
    }

    private function index(IdentityUser $user): void
    {
        $keys = IdentityProfile::keys($user);
        sort($keys, SORT_STRING);
        $query = $this->db->prepare('INSERT INTO udibo_identity_keys (lookup_key, user_key) VALUES (?, ?)');
        foreach ($keys as $key) {
            try {
                $query->execute([$key, hash('sha256', $user->id())]);
            } catch (\PDOException $error) {
                if ($error->getCode() === '23505' || ($error->errorInfo[1] ?? null) === 1062
                    || ($this->driver === 'sqlite' && str_contains($error->getMessage(), 'UNIQUE constraint failed'))) {
                    throw new IdentityError(IdentityErrorCode::IdentifierTaken, previous: $error);
                }
                throw $error;
            }
            if ($query->rowCount() !== 1) {
                throw new \RuntimeException('Identity key was not registered');
            }
        }
    }

    protected function insert(IdentityUser $user, #[\SensitiveParameter] ?PasswordCredential $credential, #[\SensitiveParameter] ?Secret $legacy): void
    {
        $id = hash('sha256', $user->id());
        $this->atomic(function () use ($id, $user, $credential, $legacy): void {
            $query = $this->db->prepare('INSERT INTO udibo_identity_users (user_key, profile, native_data, imported, revision) VALUES (?, ?, ?, ?, 0)');
            $query->execute([$id, $this->profile($user), $credential === null ? null : $this->codec->seal($id, $credential),
                $legacy === null ? null : $this->codec->seal($id, $legacy)]);
            if ($query->rowCount() !== 1) {
                throw new \RuntimeException('Identity registration failed');
            }
            $this->index($user);
        });
    }

    protected function account(string $userId): ?IdentityUser
    {
        Database::check($this->db);
        return $this->readAccount(hash('sha256', $userId));
    }

    private function readAccount(string $id): ?IdentityUser
    {
        $query = $this->db->prepare('SELECT user_key, profile FROM udibo_identity_users WHERE user_key = ?');
        $query->execute([$id]);
        return self::decode($query->fetch(\PDO::FETCH_NUM));
    }

    /** Resolve the unique owner in one consistent read of the index and current profile. */
    public function findByIdentifier(string $identifier): ?IdentityUser
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT u.user_key, u.profile FROM udibo_identity_users u
            JOIN udibo_identity_keys k ON k.user_key = u.user_key WHERE k.lookup_key = ?');
        $key = IdentityProfile::key($identifier);
        $query->execute([$key]);
        $user = self::decode($query->fetch(\PDO::FETCH_NUM));
        if ($user !== null && !in_array($key, IdentityProfile::keys($user), true)) {
            throw new \UnexpectedValueException('Inconsistent identity index');
        }
        return $user;
    }

    /** @param 'native_data'|'imported' $column */
    private function value(string $id, string $column): mixed
    {
        $query = $this->db->prepare("SELECT $column FROM udibo_identity_users WHERE user_key = ?");
        $query->execute([$id]);
        $value = $query->fetchColumn();
        return $value === false ? null : $value;
    }

    /** Read the latest committed password from the primary. */
    public function getCredential(string $userId): ?PasswordCredential
    {
        Database::check($this->db);
        $id = hash('sha256', $userId);
        return $this->codec->native($id, $this->value($id, 'native_data'));
    }

    /** Read the imported hash, if still present. */
    public function getLegacyCredential(string $userId): ?Secret
    {
        Database::check($this->db);
        $id = hash('sha256', $userId);
        return $this->codec->open($id, 'imported', $this->value($id, 'imported'));
    }

    /** @param 'native_data'|'imported'|'profile' $column */
    private function write(string $id, string $column, ?string $data): void
    {
        $query = $this->db->prepare("UPDATE udibo_identity_users SET $column = ?, revision = revision + 1 WHERE user_key = ?");
        $query->execute([$data, $id]);
        if ($query->rowCount() !== 1) {
            throw new \RuntimeException('Account update failed');
        }
    }

    /** Replace every native credential field. */
    public function setCredential(string $userId, #[\SensitiveParameter] PasswordCredential $credential): void
    {
        Database::check($this->db);
        $id = hash('sha256', $userId);
        $this->write($id, 'native_data', $this->codec->seal($id, $credential));
    }

    /** Remove the imported password hash. */
    public function clearLegacyCredential(string $userId): void
    {
        Database::check($this->db);
        $this->write(hash('sha256', $userId), 'imported', null);
    }

    private function lock(string $id): bool
    {
        $query = $this->db->prepare('UPDATE udibo_identity_users SET revision = revision + 1 WHERE user_key = ?');
        $query->execute([$id]);
        return $query->rowCount() === 1;
    }

    /** Lock before reading either credential so competing upgrades cannot overwrite a reset. */
    public function replaceCredential(string $userId, #[\SensitiveParameter] ?PasswordCredential $expected, #[\SensitiveParameter] PasswordCredential $credential, #[\SensitiveParameter] ?Secret $legacyCredential = null): bool
    {
        $id = hash('sha256', $userId);
        return $this->atomic(function () use ($id, $expected, $credential, $legacyCredential): bool {
            if (!$this->lock($id)) {
                return false;
            }
            $current = $this->codec->native($id, $this->value($id, 'native_data'));
            $import = $legacyCredential === null ? null : $this->codec->open($id, 'imported', $this->value($id, 'imported'));
            if (!self::matches($expected, $current, $legacyCredential, $import)) {
                return false;
            }
            $this->write($id, 'native_data', $this->codec->seal($id, $credential));
            return true;
        });
    }

    /** Commit the new password, imported hash removal and session revocations together. */
    public function resetCredential(string $userId, #[\SensitiveParameter] PasswordCredential $credential): int
    {
        $id = hash('sha256', $userId);
        return $this->atomic(function () use ($id, $credential): int {
            $this->write($id, 'native_data', $this->codec->seal($id, $credential));
            $this->write($id, 'imported', null);
            $now = Database::ms($this->clock->now());
            $where = 'owner_key = ? AND revoked = 0 AND ends_ms > ?';
            $revoke = $this->db->prepare("UPDATE udibo_identity_sessions SET revoked = 1 WHERE $where");
            $revoke->execute([$id, $now]);
            $remaining = $this->db->prepare("SELECT 1 FROM udibo_identity_sessions WHERE $where LIMIT 1");
            $remaining->execute([$id, $now]);
            if ($remaining->fetchColumn() !== false) {
                throw new \RuntimeException('Session revocation was incomplete');
            }
            return $revoke->rowCount();
        });
    }

    /** Replace the address, its unique index entry and verification state together. */
    public function changeEmail(string $userId, string $email): void
    {
        $id = hash('sha256', $userId);
        $this->atomic(function () use ($id, $userId, $email): void {
            if (!$this->lock($id)) {
                throw new \OutOfBoundsException('Unknown account');
            }
            $current = $this->readAccount($id) ?? throw new \UnexpectedValueException('Missing account');
            $user = new IdentityUser($userId, $current->login, $email);
            $this->db->prepare('DELETE FROM udibo_identity_keys WHERE user_key = ?')->execute([$id]);
            $this->index($user);
            $this->write($id, 'profile', $this->profile($user));
        });
    }

    /** Verify only an address still matching the issued-for mailbox. */
    public function markEmailVerified(string $userId, ?string $email = null): void
    {
        $id = hash('sha256', $userId);
        $this->atomic(function () use ($id, $userId, $email): void {
            if (!$this->lock($id)) {
                return;
            }
            $user = $this->readAccount($id);
            if ($user !== null && $user->email !== null && ($email === null || $user->email === $email)) {
                $this->write($id, 'profile', $this->profile(new IdentityUser($userId, $user->login, $user->email, true)));
            }
        });
    }
}
