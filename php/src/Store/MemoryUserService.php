<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Crypto\Password;
use Udibo\OAuth2\{Secret, UserInterface};

/**
 * Per-worker users with Argon2id password verification.
 * @template TUser of UserInterface
 * @implements UserServiceInterface<TUser>
 */
final class MemoryUserService implements UserServiceInterface
{
    /** @var array<string,true> */
    private array $clientIds = [];

    /** @var array<string,TUser> */
    private array $users = [];
    /** @var array<string,string> */
    private array $names = [];
    /** @var array<string,Secret> */
    private array $hashes = [];

    /** @internal Reserve a client subject so no user can be issued the same subject later. */
    public function reserveClientId(string $id): void
    {
        if (isset($this->users[$id]) || isset($this->clientIds[$id])) {
            throw new \InvalidArgumentException('Duplicate subject');
        }
        $this->clientIds[$id] = true;
    }

    /**
     * Register a user with a unique identifier and login name.
     * @param TUser $user
     */
    public function add(UserInterface $user, #[\SensitiveParameter] Secret $password): void
    {
        $id = $user->id();
        $name = $user->username();
        if (isset($this->clientIds[$id]) || $id === '' || $name === null || $name === '' || isset($this->users[$id]) || isset($this->names[$name])) {
            throw new \InvalidArgumentException('Invalid or duplicate user');
        }
        $this->hashes[$id] = Password::hash($password);
        $this->users[$id] = $user;
        $this->names[$name] = $id;
    }

    /** Get a user by subject. */
    public function get(string $id): ?UserInterface
    {
        return $this->users[$id] ?? null;
    }

    /** Verify a login against the stored password hash. */
    public function getAuthenticated(string $username, #[\SensitiveParameter] string $password): ?UserInterface
    {
        if ($password === '' || $password === Secret::PLACEHOLDER) {
            return null;
        }
        $id = $this->names[$username] ?? null;
        if ($id === null) {
            Password::verifyUnknown(new Secret($password));
            return null;
        }
        return Password::verify(new Secret($password), $this->hashes[$id]) ? $this->users[$id] : null;
    }
}
