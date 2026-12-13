<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Atomic persistence for single-use identity links. */
interface TokenFlowStoreInterface
{
    /** Save a link under its digest without invalidating other links. */
    public function save(#[\SensitiveParameter] TokenFlowRecord $record): void;

    /** Look up a digest, including consumed and expired records for status inspection. */
    public function get(string $tokenHash): ?TokenFlowRecord;

    /** Atomically stamp an unclaimed record once. The service checks expiry before claiming. */
    public function markConsumed(string $tokenHash, \DateTimeImmutable $consumedAt): bool;

    /** Remove pending links for one purpose and subject, retaining consumed records. */
    public function deleteBySubject(string $purpose, string $subject): void;

    /** Atomically invalidate this pair's pending links and insert the replacement. */
    public function replacePending(#[\SensitiveParameter] TokenFlowRecord $record): void;
}
