<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Identity\{IdentityError, IdentityErrorCode, IdentityUser, PasswordCredential};
use Udibo\OAuth2\Secret;

/** Single-worker accounts. Supply the session registry consulted on every authenticated request. */
class MemoryIdentityUserStore extends ReferenceIdentityUserStore
{
    /** @var array<string,IdentityUser> */
    private array $accounts = [];
    /** @var array<string,string> */
    private array $owners = [];
    /** @var array<string,PasswordCredential> */
    private array $credentials = [];
    /** @var array<string,Secret> */
    private array $legacy = [];

    /** Bind resets to the supplied authoritative session registry. */
    public function __construct(private readonly MemoryIdentitySessionService $sessions, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        parent::__construct($engine);
    }

    protected function insert(IdentityUser $user, #[\SensitiveParameter] ?PasswordCredential $credential, #[\SensitiveParameter] ?Secret $legacy): void
    {
        $id = $user->id();
        if (isset($this->accounts[$id])) {
            throw new \RuntimeException('Duplicate account ID');
        }
        $this->index($user);
        if ($credential !== null) {
            $this->credentials[$id] = $credential;
        }
        if ($legacy !== null) {
            $this->legacy[$id] = $legacy;
        }
    }

    private function index(IdentityUser $user): void
    {
        $id = $user->id();
        $keys = IdentityProfile::keys($user);
        foreach ($keys as $key) {
            if (isset($this->owners[$key]) && $this->owners[$key] !== $id) {
                throw new IdentityError(IdentityErrorCode::IdentifierTaken);
            }
        }
        if (isset($this->accounts[$id])) {
            foreach (IdentityProfile::keys($this->accounts[$id]) as $old) {
                unset($this->owners[$old]);
            }
        }
        foreach ($keys as $key) {
            $this->owners[$key] = $id;
        }
        $this->accounts[$id] = $user;
    }

    protected function account(string $userId): ?IdentityUser
    {
        return $this->accounts[$userId] ?? null;
    }

    /** Resolve a login or mailbox using the shared exact-match index. */
    public function findByIdentifier(string $identifier): ?IdentityUser
    {
        $id = $this->owners[IdentityProfile::key($identifier)] ?? null;
        return $id === null ? null : $this->account($id);
    }

    /** Read the current native credential. */
    public function getCredential(string $userId): ?PasswordCredential
    {
        return $this->credentials[$userId] ?? null;
    }

    /** Replace every native credential field. */
    public function setCredential(string $userId, #[\SensitiveParameter] PasswordCredential $credential): void
    {
        if (!isset($this->accounts[$userId])) {
            throw new \OutOfBoundsException('Unknown account');
        }
        $this->credentials[$userId] = $credential;
    }

    /** Replace a credential only while the native and supplied imported hash still match. */
    public function replaceCredential(string $userId, #[\SensitiveParameter] ?PasswordCredential $expected, #[\SensitiveParameter] PasswordCredential $credential, #[\SensitiveParameter] ?Secret $legacyCredential = null): bool
    {
        if (!isset($this->accounts[$userId]) || !self::matches($expected, $this->getCredential($userId), $legacyCredential, $this->getLegacyCredential($userId))) {
            return false;
        }
        $this->setCredential($userId, $credential);
        return true;
    }

    /** Reset both credential forms and revoke live sessions as a single operation. */
    public function resetCredential(string $userId, #[\SensitiveParameter] PasswordCredential $credential): int
    {
        // No provisional state is visible if the application clock suspends or throws.
        $staged = clone $this;
        $staged->setCredential($userId, $credential);
        $staged->clearLegacyCredential($userId);
        $revoked = $this->sessions->revokeAllByUser($userId);
        $this->credentials[$userId] = $staged->credentials[$userId];
        unset($this->legacy[$userId]);
        return $revoked;
    }

    /** Read a foreign hash for a migration verifier. */
    public function getLegacyCredential(string $userId): ?Secret
    {
        return $this->legacy[$userId] ?? null;
    }

    /** Delete only the selected imported hash. */
    public function clearLegacyCredential(string $userId): void
    {
        unset($this->legacy[$userId]);
    }

    /** Replace the mailbox and require fresh verification. */
    public function changeEmail(string $userId, string $email): void
    {
        $user = $this->account($userId) ?? throw new \OutOfBoundsException('Unknown account');
        $this->index(new IdentityUser($userId, $user->login, $email));
    }

    /** Verify the current address if it matches the address on the link. */
    public function markEmailVerified(string $userId, ?string $email = null): void
    {
        $user = $this->account($userId);
        if ($user !== null && $user->email !== null && ($email === null || $email === $user->email)) {
            $this->accounts[$userId] = new IdentityUser($userId, $user->login, $user->email, true);
        }
    }
}
