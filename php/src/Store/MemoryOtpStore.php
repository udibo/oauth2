<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Single-worker test store. Retains inactive records to count overlapping attempts. */
final class MemoryOtpStore implements OtpStoreInterface
{
    /** @var array<string,OtpRecord> */
    private array $records = [];
    /** @var array<string,true> */
    private array $active = [];

    /** Keep delivery order to break creation-time ties. */
    public function create(#[\SensitiveParameter] OtpRecord $record): void
    {
        $key = ':' . $record->id;
        if (isset($this->records[$key])) {
            throw new \RuntimeException('Duplicate code ID');
        }
        $this->records[$key] = $record;
        $this->active[$key] = true;
    }

    /** Select by creation time, breaking ties with insertion order. */
    public function findActive(string $email, string $purpose): ?OtpRecord
    {
        $latest = null;
        foreach ($this->active as $key => $_) {
            $record = $this->records[$key];
            if ($record->email === $email && $record->purpose === $purpose && ($latest === null || $record->createdAt >= $latest->createdAt)) {
                $latest = $record;
            }
        }
        return $latest;
    }

    /** Charge one guess, including attempts that overlapped a claim. */
    public function recordAttempt(string $id): int
    {
        $key = ':' . $id;
        $record = $this->records[$key] ?? null;
        if ($record === null) {
            return 0;
        }
        $this->records[$key] = $record->withAttempts($record->attempts + 1);
        return $this->records[$key]->attempts;
    }

    /** Only the first successful claim can retire earlier deliveries. */
    public function consume(string $id, ?string $subject = null): bool
    {
        $slot = ':' . $id;
        if (!isset($this->active[$slot])) {
            return false;
        }
        $target = $this->records[$slot];
        if ($target->subject !== $subject) {
            return false;
        }
        foreach ($this->active as $key => $_) {
            $record = $this->records[$key];
            if ($record->email === $target->email && $record->purpose === $target->purpose && $record->createdAt <= $target->createdAt) {
                unset($this->active[$key]);
            }
        }
        return true;
    }

    /** Withdraw one delivery. */
    public function invalidateById(string $id): void
    {
        unset($this->active[':' . $id]);
    }

    /** Retire every delivery for the exact pair. */
    public function invalidate(string $email, string $purpose): void
    {
        foreach ($this->active as $key => $_) {
            $record = $this->records[$key];
            if ($record->email === $email && $record->purpose === $purpose) {
                unset($this->active[$key]);
            }
        }
    }
}
