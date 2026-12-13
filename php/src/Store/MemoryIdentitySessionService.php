<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Identity\{ListableSessionServiceInterface, RevocableSessionServiceInterface, SessionSummary};

/** Single-worker session status registry. The application authenticates its cookies separately. */
final class MemoryIdentitySessionService implements RevocableSessionServiceInterface, ListableSessionServiceInterface
{
    /** @var array<string,array{string,SessionSummary,int,bool}> */
    private array $rows = [];

    /** Read all lifetime boundaries on the application clock. */
    public function __construct(private readonly ClockInterface $clock) {}

    /** Register a unique non-secret ID. The earliest absolute or idle deadline wins. */
    public function add(string $userId, SessionSummary $session, \DateTimeImmutable $expiresAt, ?\DateTimeImmutable $idleExpiresAt = null): void
    {
        if (isset($this->rows[$session->id])) {
            throw new \LogicException('Session ID already registered');
        }
        $ends = Database::ms(min($expiresAt, $idleExpiresAt ?? $expiresAt));
        $this->rows[$session->id] = [$userId, $session, $ends, false];
    }

    /** Check status only after authenticating the session and binding it to the owner. */
    public function isLive(string $userId, string $id): bool
    {
        $row = $this->rows[$id] ?? null;
        return $row !== null && $row[0] === $userId && !$row[3] && $row[2] > Database::ms($this->clock->now());
    }

    /** Revoke all live sessions for this owner and return the count. */
    public function revokeAllByUser(string $userId): int
    {
        return $this->revoke($userId, null);
    }

    /** Revoke all live sessions except the selected record and return the count. */
    public function revokeOthers(string $userId, string $keepSessionId): int
    {
        return $this->revoke($userId, $keepSessionId);
    }

    private function revoke(string $userId, ?string $keep): int
    {
        $now = Database::ms($this->clock->now());
        $count = 0;
        foreach ($this->rows as [$owner, $session, $ends, $revoked]) {
            if ($owner === $userId && $session->id !== $keep && !$revoked && $ends > $now) {
                $this->rows[$session->id][3] = true;
                ++$count;
            }
        }
        return $count;
    }

    /** @return list<SessionSummary> Live sessions in descending activity order. */
    public function listByUser(string $userId): array
    {
        $now = Database::ms($this->clock->now());
        $result = [];
        foreach ($this->rows as [$owner, $session, $ends, $revoked]) {
            if ($owner === $userId && !$revoked && $ends > $now) {
                $result[] = $session;
            }
        }
        usort($result, static fn(SessionSummary $a, SessionSummary $b): int => $b->lastSeenAt <=> $a->lastSeenAt);
        return $result;
    }
}
