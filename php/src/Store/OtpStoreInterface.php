<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Keep deliveries distinct, or replace the active code on resend. With replacement a failed resend leaves no valid code. */
interface OtpStoreInterface
{
    /** Store a new active record. */
    public function create(#[\SensitiveParameter] OtpRecord $record): void;

    /** Return the most recently issued active record even if expired. The last insertion wins ties. */
    public function findActive(string $email, string $purpose): ?OtpRecord;

    /**
     * Charge an attempt atomically and return the new count or zero for an unknown record.
     * Unknown IDs must take the same persistence path, not an in-process pre-check, because verification uses one
     * to equalize missing-record and live-record failures.
     */
    public function recordAttempt(string $id): int;

    /** Atomically spend one record and retire all earlier or simultaneous codes for this pair. A failed claim changes nothing. */
    public function consume(string $id): bool;

    /** Withdraw a specific delivery without disturbing other codes. */
    public function invalidateById(string $id): void;

    /** Withdraw all active codes for one mailbox and purpose. */
    public function invalidate(string $email, string $purpose): void;
}
