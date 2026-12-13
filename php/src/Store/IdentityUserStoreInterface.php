<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Identity\{IdentityUserInterface, PasswordCredential};
use Udibo\OAuth2\Secret;

/**
 * Account lookup and atomic credential persistence.
 * @template TUser of IdentityUserInterface
 */
interface IdentityUserStoreInterface
{
    /**
     * Register a unique account. Refuse ambiguous identifiers with identifier_taken.
     * @param array<array-key,mixed> $profile
     * @return TUser
     */
    public function create(array $profile, #[\SensitiveParameter] PasswordCredential $credential): IdentityUserInterface;

    /** @return TUser|null The unique owner of this sign-in key. */
    public function findByIdentifier(string $identifier): ?IdentityUserInterface;

    /** @return TUser|null Account owning this email under the configured lookup policy. */
    public function findByEmail(string $email): ?IdentityUserInterface;

    /**
     * Return the stored mailbox spelling for mail delivery and binding.
     * @param TUser $user
     */
    public function emailOf(IdentityUserInterface $user): ?string;

    /** Read committed state from the primary, including after a lost conditional update. */
    public function getCredential(string $userId): ?PasswordCredential;

    /** Replace all fields of the native credential. */
    public function setCredential(string $userId, #[\SensitiveParameter] PasswordCredential $credential): void;

    /** Atomically replace the password, clear any imported hash and revoke all sessions. Return the revocation count. */
    public function resetCredential(string $userId, #[\SensitiveParameter] PasswordCredential $credential): int;

    /** Replace only while every expected field and any supplied legacy binding match. Null expects no native credential. */
    public function replaceCredential(
        string $userId,
        #[\SensitiveParameter]
        ?PasswordCredential $expected,
        #[\SensitiveParameter]
        PasswordCredential $credential,
        #[\SensitiveParameter]
        ?Secret $legacyCredential = null,
    ): bool;

    /** Idempotently verify only the current address matching the issued-for email, if supplied. */
    public function markEmailVerified(string $userId, ?string $email = null): void;

    /** Return the imported password hash, if still present. */
    public function getLegacyCredential(string $userId): ?Secret;

    /** Remove only this account's imported password hash. */
    public function clearLegacyCredential(string $userId): void;
}
