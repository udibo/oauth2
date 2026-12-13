<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal Shared transitions inside one per-user critical section. */
trait MfaOperations
{
    /** Read the user's active and pending enrollments together. */
    public function getTotp(string $userId): ?MfaTotpRecord
    {
        return $this->read($userId)->record;
    }

    /** Replace the pending seed without disabling the active credential. */
    public function setPendingTotp(string $userId, #[\SensitiveParameter] Secret $secretBase32): void
    {
        if ($secretBase32->expose() === '') {
            throw new \InvalidArgumentException('Expected a TOTP secret');
        }
        $this->change($userId, static function (MfaAccount $account) use ($secretBase32): bool {
            $current = $account->record;
            $account->record = new MfaTotpRecord($current?->secretBase32, $current?->lastStep, $secretBase32);
            return true;
        });
    }

    /** Promote only the matching pending seed and spend its confirmation step.
     * Return false for missing or superseded enrollments. */
    public function activateTotp(string $userId, #[\SensitiveParameter] Secret $secretBase32, int $lastStep): bool
    {
        return $this->change($userId, static function (MfaAccount $account) use ($secretBase32, $lastStep): bool {
            $pending = $account->record?->pendingSecretBase32;
            if ($pending === null || !$pending->matches($secretBase32->expose())) {
                return false;
            }
            $account->record = new MfaTotpRecord($pending, $lastStep);
            return true;
        });
    }

    /** Remove both seeds without changing recovery hashes. */
    public function clearTotp(string $userId): void
    {
        $this->change($userId, static function (MfaAccount $account): bool {
            $account->record = null;
            return true;
        });
    }

    /** Admit each increasing time step at most once.
     * Return false for a missing record or a step at or below the replay guard. */
    public function advanceLastStep(string $userId, int $step): bool
    {
        return $this->change($userId, static function (MfaAccount $account) use ($step): bool {
            $current = $account->record;
            if ($current === null || $step <= ($current->lastStep ?? -1)) {
                return false;
            }
            $account->record = new MfaTotpRecord($current->secretBase32, $step, $current->pendingSecretBase32);
            return true;
        });
    }

    /** @return list<string> Remaining recovery digests in issuance order. */
    public function getRecoveryHashes(string $userId): array
    {
        return array_map(static fn(Secret $value): string => $value->expose(), $this->read($userId)->hashes);
    }

    /** Replace the recovery set atomically.
     * @param list<string> $hashes
     */
    public function setRecoveryHashes(string $userId, #[\SensitiveParameter] array $hashes): void
    {
        $copy = [];
        foreach ($hashes as $hash) {
            if ($hash === '') {
                throw new \InvalidArgumentException('Expected a recovery digest');
            }
            $copy[] = new Secret($hash);
        }
        $this->change($userId, static function (MfaAccount $account) use ($copy): bool {
            $account->hashes = $copy;
            return true;
        });
    }

    /** Remove one matching recovery digest exactly once.
     * Return false for missing or previously spent digests. */
    public function consumeRecoveryHash(string $userId, #[\SensitiveParameter] string $hash): bool
    {
        return $this->change($userId, static function (MfaAccount $account) use ($hash): bool {
            $found = null;
            foreach ($account->hashes as $index => $stored) {
                if ($stored->matches($hash)) {
                    $found ??= $index;
                }
            }
            if ($found === null) {
                return false;
            }
            array_splice($account->hashes, $found, 1);
            return true;
        });
    }
}
