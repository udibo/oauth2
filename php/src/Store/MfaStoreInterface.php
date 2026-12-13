<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** Atomic TOTP enrollment, replay protection and single-use recovery digests.
 * Encrypt persisted seeds. Claims must be atomic across all workers and leave
 * state unchanged on failure. */
interface MfaStoreInterface
{
    /** Read the user's active and pending enrollments together. */
    public function getTotp(string $userId): ?MfaTotpRecord;

    /** Replace the pending seed without disabling the active credential. */
    public function setPendingTotp(string $userId, #[\SensitiveParameter] Secret $secretBase32): void;

    /** Promote only the matching pending seed and spend its confirmation step.
     * Return false for missing or superseded enrollments. */
    public function activateTotp(string $userId, #[\SensitiveParameter] Secret $secretBase32, int $lastStep): bool;

    /** Remove both seeds without changing recovery hashes. */
    public function clearTotp(string $userId): void;

    /** Admit each increasing time step at most once.
     * Return false for a missing record or a step at or below the replay guard. */
    public function advanceLastStep(string $userId, int $step): bool;

    /** @return list<string> Remaining recovery digests in issuance order. */
    public function getRecoveryHashes(string $userId): array;

    /** Replace the recovery set atomically.
     * @param list<string> $hashes
     */
    public function setRecoveryHashes(string $userId, #[\SensitiveParameter] array $hashes): void;

    /** Remove one matching recovery digest exactly once.
     * Return false for missing or previously spent digests. */
    public function consumeRecoveryHash(string $userId, #[\SensitiveParameter] string $hash): bool;
}
