<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Single-worker link storage with atomic, non-suspending claims and replacements. */
final class MemoryTokenFlowStore implements TokenFlowStoreInterface
{
    /** @var array<string,TokenFlowRecord> */
    private array $records = [];

    /** Save a link under its digest without invalidating other links. */
    public function save(#[\SensitiveParameter] TokenFlowRecord $record): void
    {
        $this->records[$record->tokenHash] = $record;
    }

    /** Look up a digest, including consumed and expired records for status inspection. */
    public function get(string $tokenHash): ?TokenFlowRecord
    {
        return $this->records[$tokenHash] ?? null;
    }

    /** Atomically stamp an unclaimed record once. The service checks expiry before claiming. */
    public function markConsumed(string $tokenHash, \DateTimeImmutable $consumedAt): bool
    {
        $row = $this->get($tokenHash);
        if ($row === null || $row->consumedAt !== null) {
            return false;
        }
        $this->records[$tokenHash] = new TokenFlowRecord(
            $row->tokenHash,
            $row->purpose,
            $row->subject,
            $row->expiresAt,
            $row->createdAt,
            $row->data(),
            $consumedAt,
        );
        return true;
    }

    /** Remove pending links for one purpose and subject, retaining consumed records. */
    public function deleteBySubject(string $purpose, string $subject): void
    {
        foreach ($this->records as $id => $record) {
            if ($record->subject === $subject && $record->purpose === $purpose && $record->consumedAt === null) {
                unset($this->records[$id]);
            }
        }
    }

    /** Atomically invalidate this pair's pending links and insert the replacement. */
    public function replacePending(#[\SensitiveParameter] TokenFlowRecord $record): void
    {
        $this->deleteBySubject($record->purpose, $record->subject);
        $this->save($record);
    }
}
