<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Application-owned persistence for WebAuthn credentials. */
interface PasskeyStoreInterface
{
    /** @return list<Passkey> Owner's credentials oldest first by createdAt, breaking ties by registration order. Filter by relying party when supplied. */
    public function listPasskeys(string $userId, ?string $rpId = null): array;

    /** Look up a credential across all owners and relying parties. */
    public function findPasskey(string $credentialId): ?Passkey;

    /** Atomically enforce global credential uniqueness and the owner's registration limit. */
    public function addPasskey(Passkey $passkey, int $limit): PasskeyAddResult;

    /** Atomically update counter, backup flag and usage time. Return false on removal or counter mismatch. */
    public function recordUse(string $credentialId, PasskeyUse $use): bool;

    /** Change the display label only for the owning user. */
    public function renamePasskey(string $userId, string $credentialId, string $name): bool;

    /** Remove the credential only for the owning user. */
    public function removePasskey(string $userId, string $credentialId): bool;
}
