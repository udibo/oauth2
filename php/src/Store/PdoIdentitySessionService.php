<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Identity\{ListableSessionServiceInterface, RevocableSessionServiceInterface, SessionSummary};

/** Shared session status registry using schema/identity-sessions.sql. Authenticate cookies separately. */
final readonly class PdoIdentitySessionService implements RevocableSessionServiceInterface, ListableSessionServiceInterface
{
    private const string TIME = 'Y-m-d\TH:i:s.uP';
    private string $driver;

    /** Open a dedicated connection and use the application clock for deadlines. */
    public function __construct(private \PDO $db, private ClockInterface $clock)
    {
        $this->driver = Database::driver($db, 'udibo_identity_sessions');
    }

    /** Register a unique non-secret ID. The earliest absolute or idle deadline wins. */
    public function add(string $userId, SessionSummary $session, \DateTimeImmutable $expiresAt, ?\DateTimeImmutable $idleExpiresAt = null): void
    {
        Database::check($this->db);
        $ends = Database::ms(min($expiresAt, $idleExpiresAt ?? $expiresAt));
        $data = json_encode([
            $session->id, $session->createdAt->format(self::TIME), $session->lastSeenAt->format(self::TIME),
            $session->userAgent, $session->location,
        ], JSON_THROW_ON_ERROR);
        if ($this->driver === 'mysql' && strlen($data) > 65535) {
            throw new \LengthException('Session summary exceeds MySQL TEXT capacity');
        }
        $query = $this->db->prepare('INSERT INTO udibo_identity_sessions (session_key, owner_key, ends_ms, revoked, summary) VALUES (?, ?, ?, 0, ?)');
        $query->execute([hash('sha256', $session->id), hash('sha256', $userId), $ends, $data]);
        if ($query->rowCount() !== 1) {
            throw new \RuntimeException('Session registration failed');
        }
    }

    /** Check status only after authenticating the session and binding it to the owner. */
    public function isLive(string $userId, string $id): bool
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT 1 FROM udibo_identity_sessions WHERE session_key = ? AND owner_key = ? AND revoked = 0 AND ends_ms > ?');
        $query->execute([hash('sha256', $id), hash('sha256', $userId), Database::ms($this->clock->now())]);
        return $query->fetchColumn() !== false;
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
        Database::check($this->db);
        $sql = 'UPDATE udibo_identity_sessions SET revoked = 1 WHERE owner_key = ? AND revoked = 0 AND ends_ms > ?';
        $args = [hash('sha256', $userId), Database::ms($this->clock->now())];
        if ($keep !== null) {
            $sql .= ' AND session_key <> ?';
            $args[] = hash('sha256', $keep);
        }
        return Database::retry($this->driver, function () use ($sql, $args): int {
            $query = $this->db->prepare($sql);
            $query->execute($args);
            return $query->rowCount();
        });
    }

    /** @return list<SessionSummary> Live sessions in descending activity order. */
    public function listByUser(string $userId): array
    {
        Database::check($this->db);
        $query = $this->db->prepare('SELECT session_key, summary FROM udibo_identity_sessions WHERE owner_key = ? AND revoked = 0 AND ends_ms > ?');
        $query->execute([hash('sha256', $userId), Database::ms($this->clock->now())]);
        $result = [];
        while (($row = $query->fetch(\PDO::FETCH_NUM)) !== false) {
            $data = is_string($row[1]) ? json_decode($row[1], depth: 3, flags: JSON_THROW_ON_ERROR) : null;
            if (!is_array($data) || count($data) !== 5 || !is_string($data[0]) || hash('sha256', $data[0]) !== $row[0]
                || !is_string($data[1]) || !is_string($data[2]) || ($data[3] !== null && !is_string($data[3]))
                || ($data[4] !== null && !is_string($data[4]))) {
                throw new \UnexpectedValueException('Invalid session summary');
            }
            $result[] = new SessionSummary(
                $data[0],
                StoredToken::time($data[1]) ?? throw new \UnexpectedValueException('Missing creation time'),
                StoredToken::time($data[2]) ?? throw new \UnexpectedValueException('Missing activity time'),
                $data[3],
                $data[4],
            );
        }
        usort($result, static fn(SessionSummary $a, SessionSummary $b): int => $b->lastSeenAt <=> $a->lastSeenAt);
        return $result;
    }
}
