<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Single-worker MFA store. Operations never suspend. */
final class MemoryMfaStore implements MfaStoreInterface
{
    use MfaOperations;

    /** @var array<string,MfaAccount> */
    private array $accounts = [];

    private function read(string $userId): MfaAccount
    {
        return $this->accounts[$userId] ?? new MfaAccount();
    }

    /** @param \Closure(MfaAccount):bool $operation */
    private function change(string $userId, #[\SensitiveParameter] \Closure $operation): bool
    {
        $account = $this->read($userId);
        $result = $operation($account);
        if ($account->record === null && $account->hashes === []) {
            unset($this->accounts[$userId]);
        } else {
            $this->accounts[$userId] = $account;
        }
        return $result;
    }
}
