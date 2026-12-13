<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** In-process WebAuthn credential storage with synchronous, non-suspending updates. */
final class MemoryPasskeyStore implements PasskeyStoreInterface
{
    /** @var array<string,Passkey> */
    private array $keys = [];

    /** @return list<Passkey> Owner's credentials oldest first by createdAt, breaking ties by registration order. Filter by relying party when supplied. */
    public function listPasskeys(string $userId, ?string $rpId = null): array
    {
        $keys = array_values(array_filter($this->keys, static fn(Passkey $key): bool
            => $key->userId === $userId && ($rpId === null || $rpId === $key->rpId)));
        usort($keys, static fn(Passkey $a, Passkey $b): int => $a->createdAt <=> $b->createdAt);
        return $keys;
    }

    /** Look up a credential across all owners and relying parties. */
    public function findPasskey(string $credentialId): ?Passkey
    {
        return $this->keys[$credentialId] ?? null;
    }

    /** Atomically enforce global credential uniqueness and the owner's registration limit. */
    public function addPasskey(Passkey $passkey, int $limit): PasskeyAddResult
    {
        if (isset($this->keys[$passkey->credentialId])) {
            return PasskeyAddResult::Duplicate;
        }
        if (count($this->listPasskeys($passkey->userId)) >= $limit) {
            return PasskeyAddResult::LimitReached;
        }
        $this->keys[$passkey->credentialId] = $passkey;
        return PasskeyAddResult::Added;
    }

    /** Atomically update counter, backup flag and usage time. Return false on removal or counter mismatch. */
    public function recordUse(string $credentialId, PasskeyUse $use): bool
    {
        $key = $this->findPasskey($credentialId);
        if ($key === null || $key->signCount !== $use->previousSignCount) {
            return false;
        }
        $this->keys[$credentialId] = new Passkey(
            $credentialId,
            $key->userId,
            $key->rpId,
            $key->publicKey,
            $use->signCount,
            $key->transports,
            $key->aaguid,
            $key->multiDevice,
            $use->backedUp,
            $key->name,
            $key->createdAt,
            $use->usedAt,
        );
        return true;
    }

    /** Change the display label only for the owning user. */
    public function renamePasskey(string $userId, string $credentialId, string $name): bool
    {
        $key = $this->findPasskey($credentialId);
        if ($key === null || $key->userId !== $userId) {
            return false;
        }
        $this->keys[$credentialId] = new Passkey(
            $credentialId,
            $userId,
            $key->rpId,
            $key->publicKey,
            $key->signCount,
            $key->transports,
            $key->aaguid,
            $key->multiDevice,
            $key->backedUp,
            $name,
            $key->createdAt,
            $key->lastUsedAt,
        );
        return true;
    }

    /** Remove the credential only for the owning user. */
    public function removePasskey(string $userId, string $credentialId): bool
    {
        if ($this->findPasskey($credentialId)?->userId !== $userId) {
            return false;
        }
        unset($this->keys[$credentialId]);
        return true;
    }
}
