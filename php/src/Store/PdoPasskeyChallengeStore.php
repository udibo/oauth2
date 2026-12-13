<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Secret;

/** Single-use WebAuthn challenges. Install schema/challenges.sql on a transactional database. */
final readonly class PdoPasskeyChallengeStore implements PasskeyChallengeStoreInterface
{
    private string $driver;

    /** Use a dedicated connection and the verifier's clock. */
    public function __construct(private \PDO $connection, private ClockInterface $clock)
    {
        $this->driver = Database::driver($connection, 'udibo_challenges');
    }

    /** Save a challenge and discard expired ceremonies. */
    public function put(#[\SensitiveParameter] string $ceremonyId, PasskeyChallenge $challenge): void
    {
        $slot = CeremonySlot::of($ceremonyId);
        $payload = json_encode([
            'challenge' => $challenge->challenge,
            'ceremony' => $challenge->ceremony->value,
            'rpId' => $challenge->rpId,
            'userId' => $challenge->userId,
            'expiresAt' => $challenge->expiresAt->format('Y-m-d\TH:i:s.uP'),
        ], JSON_THROW_ON_ERROR);
        $now = Database::ms($this->clock->now());
        Database::check($this->connection);
        $this->connection->prepare('DELETE FROM udibo_challenges WHERE until_ms <= ?')->execute([$now]);
        $conflict = $this->driver === 'mysql'
            ? 'ON DUPLICATE KEY UPDATE payload = VALUES(payload), until_ms = VALUES(until_ms)'
            : 'ON CONFLICT(slot) DO UPDATE SET payload = excluded.payload, until_ms = excluded.until_ms';
        $write = $this->connection->prepare("INSERT INTO udibo_challenges (slot, payload, until_ms) VALUES (?, ?, ?) $conflict");
        $write->execute([$slot, $payload, Database::ms($challenge->expiresAt)]);
        if ($write->rowCount() === 0) {
            $read = $this->connection->prepare('SELECT payload FROM udibo_challenges WHERE slot = ?');
            $read->execute([$slot]);
            if ($read->fetchColumn() !== $payload) {
                throw new \RuntimeException('Challenge was not persisted');
            }
        }
    }

    /** Claim under a row lock, returning data only after the delete commits. */
    public function take(#[\SensitiveParameter] string $ceremonyId): ?PasskeyChallenge
    {
        if ($ceremonyId === '' || $ceremonyId === Secret::PLACEHOLDER) {
            return null;
        }
        $slot = CeremonySlot::of($ceremonyId);
        $db = $this->connection;
        Database::check($db);
        $db->beginTransaction();
        try {
            if ($this->driver === 'sqlite') {
                // Acquire SQLite's write lock before reading, even with a deferred transaction.
                $db->prepare('UPDATE udibo_challenges SET slot = slot WHERE slot = ?')->execute([$slot]);
            }
            $lock = $this->driver === 'sqlite' ? '' : ' FOR UPDATE';
            $query = $db->prepare("SELECT payload FROM udibo_challenges WHERE slot = ?$lock");
            $query->execute([$slot]);
            $payload = $query->fetchColumn();
            $query->closeCursor();
            if ($payload === false) {
                $db->rollBack();
                return null;
            }
            $delete = $db->prepare('DELETE FROM udibo_challenges WHERE slot = ?');
            $delete->execute([$slot]);
            if ($delete->rowCount() !== 1 || !is_string($payload)) {
                throw new \RuntimeException('Failed to claim challenge');
            }
            $db->commit();
        } catch (\Throwable $failure) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            throw $failure;
        }
        $data = json_decode($payload, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass || !is_string($data->challenge ?? null) || !is_string($data->ceremony ?? null)
            || !is_string($data->rpId ?? null) || !is_string($data->expiresAt ?? null)
            || !property_exists($data, 'userId') || ($data->userId !== null && !is_string($data->userId))) {
            throw new \UnexpectedValueException('Malformed stored ceremony');
        }
        $time = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.uP', $data->expiresAt);
        if ($time === false || $time->format('Y-m-d\TH:i:s.uP') !== $data->expiresAt) {
            throw new \UnexpectedValueException('Malformed ceremony expiry');
        }
        return new PasskeyChallenge($data->challenge, PasskeyCeremonyKind::from($data->ceremony), $data->rpId, $time, $data->userId);
    }
}
