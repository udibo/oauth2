<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Identity\{IdentityUser, IdentityUserInterface, PasswordCredential};
use Udibo\OAuth2\Secret;

/**
 * Reference signup by login and email. Both share one lookup namespace.
 * @implements IdentityUserStoreInterface<IdentityUser>
 */
abstract class ReferenceIdentityUserStore implements IdentityUserStoreInterface
{
    private readonly \Random\Randomizer $random;

    /** @internal */
    protected function __construct(\Random\CryptoSafeEngine $engine)
    {
        $this->random = new \Random\Randomizer($engine);
    }

    /** @internal */
    abstract protected function insert(IdentityUser $user, #[\SensitiveParameter] ?PasswordCredential $credential, #[\SensitiveParameter] ?Secret $legacy): void;

    /** @internal */
    abstract protected function account(string $userId): ?IdentityUser;

    /**
     * @internal
     * @param array<array-key,mixed> $profile
     */
    protected function newAccount(array $profile): IdentityUser
    {
        return IdentityProfile::create($profile, $this->random);
    }

    /**
     * Create an unverified account with a native credential. Use login (then username, then identifier) and email. Other fields are ignored.
     * @param array<array-key,mixed> $profile
     */
    final public function create(array $profile, #[\SensitiveParameter] PasswordCredential $credential): IdentityUser
    {
        $user = $this->newAccount($profile);
        $this->insert($user, $credential, null);
        return $user;
    }

    /**
     * Import an account with a foreign password hash and no native credential.
     * @param array<array-key,mixed> $profile
     */
    final public function import(array $profile, #[\SensitiveParameter] Secret $legacyCredential): IdentityUser
    {
        if ($legacyCredential->expose() === '') {
            throw new \InvalidArgumentException('Expected an imported hash');
        }
        $user = $this->newAccount($profile);
        $this->insert($user, null, $legacyCredential);
        return $user;
    }

    /** Return the unique account whose current mailbox matches the address. */
    final public function findByEmail(string $email): ?IdentityUser
    {
        $user = $this->findByIdentifier($email);
        return $user instanceof IdentityUser && $user->email !== null && IdentityProfile::key($user->email) === IdentityProfile::key($email) ? $user : null;
    }

    /** Re-read the current mailbox before issuing mail to this account. */
    final public function emailOf(IdentityUserInterface $user): ?string
    {
        return $this->account($user->id())?->email;
    }

    /** Change the mailbox and invalidate previous verification atomically. */
    abstract public function changeEmail(string $userId, string $email): void;

    /** @internal */
    final protected static function matches(
        #[\SensitiveParameter]
        ?PasswordCredential $expected,
        #[\SensitiveParameter]
        ?PasswordCredential $actual,
        #[\SensitiveParameter]
        ?Secret $binding,
        #[\SensitiveParameter]
        ?Secret $stored,
    ): bool {
        return ($expected === null ? $actual === null : $actual !== null && $actual->matches($expected))
            && ($binding === null || ($stored !== null && $stored->matches($binding->expose())));
    }
}
