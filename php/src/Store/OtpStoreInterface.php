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

    /** Charge an attempt atomically and return the new count or zero for an unknown record. */
    public function recordAttempt(string $id): int;

    /** Atomically spend a record only when its stored subject matches, then retire earlier or simultaneous codes for this pair. */
    public function consume(string $id, ?string $subject = null): bool;

    /** Withdraw a specific delivery without disturbing other codes. */
    public function invalidateById(string $id): void;

    /** Withdraw all active codes for one mailbox and purpose. */
    public function invalidate(string $email, string $purpose): void;
}
