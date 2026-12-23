<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Crypto\Password;
use Udibo\OAuth2\{Secret, User};

/**
 * Database reference service for immutable users. Install schema/principals.sql.
 * @implements UserServiceInterface<User>
 */
final readonly class PdoUserService implements UserServiceInterface
{
    /** Use a dedicated connection to a transactional database. */
    public function __construct(private \PDO $connection)
    {
        Database::driver($connection, 'udibo_principals');
    }

    /** Register a unique login and subject using an Argon2id password record. */
    public function add(User $user, #[\SensitiveParameter] Secret $password): void
    {
        Database::check($this->connection);
        $name = $user->username() ?? throw new \InvalidArgumentException('Missing login name');
        $payload = json_encode(['id' => $user->id(), 'username' => $name], JSON_THROW_ON_ERROR);
        $insert = $this->connection->prepare("INSERT INTO udibo_principals (slot,kind,login_slot,credential,payload) VALUES (?,'u',?,?,?)");
        $insert->execute([hash('sha256', $user->id()), hash('sha256', $name), Password::hash($password)->expose(), $payload]);
        if ($insert->rowCount() !== 1) {
            throw new \RuntimeException('User registration failed');
        }
    }

    /** Look up a user without loading the password record. */
    public function get(string $id): ?User
    {
        Database::check($this->connection);
        $query = $this->connection->prepare("SELECT payload FROM udibo_principals WHERE kind = 'u' AND slot = ?");
        $query->execute([hash('sha256', $id)]);
        $payload = $query->fetchColumn();
        if ($payload === false) {
            return null;
        }
        $user = self::decode($payload);
        return $user->id() === $id ? $user : null;
    }

    /** Verify a password and return the user read with that credential. */
    public function getAuthenticated(string $username, #[\SensitiveParameter] string $password): ?User
    {
        if ($password === '' || $password === Secret::PLACEHOLDER) {
            return null;
        }
        Database::check($this->connection);
        $query = $this->connection->prepare("SELECT payload,credential,slot FROM udibo_principals WHERE kind = 'u' AND login_slot = ?");
        $query->execute([hash('sha256', $username)]);
        $row = $query->fetch(\PDO::FETCH_NUM);
        if (!is_array($row) || !is_string($row[1])) {
            Password::verifyUnknown(new Secret($password));
            return null;
        }
        if (!Password::verify(new Secret($password), new Secret($row[1]))) {
            return null;
        }
        $user = self::decode($row[0]);
        return hash('sha256', $user->id()) === $row[2] && $user->username() === $username ? $user : null;
    }

    private static function decode(mixed $payload): User
    {
        $data = is_string($payload) ? json_decode($payload, flags: JSON_THROW_ON_ERROR) : null;
        if (!$data instanceof \stdClass || !is_string($data->id ?? null) || !is_string($data->username ?? null)) {
            throw new \UnexpectedValueException('Invalid user record');
        }
        return new User($data->id, $data->username);
    }
}
