<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Client\LogoutTokenSubject;
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Store\Database;
use Udibo\OAuth2\Secret;

/** Encrypted sessions shared by workers using schema/bff-sessions.sql. */
final readonly class PdoSessionStore implements BoundedSessionStoreInterface, RefreshLockStoreInterface, BackchannelLogoutStoreInterface
{
    /** @var \Closure(): int */
    private \Closure $ticks;
    /** @var \Closure(int):void */
    private \Closure $pause;
    private string $binding;
    private Secret $key;
    /**
     * Share a 32-byte key across workers. Use a separate namespace for each issuer and client.
     * @param (\Closure(): int)|null $monotonicNanoseconds
     * @param (\Closure(int):void)|null $waitMicroseconds
     * Keep the transport timeout shorter than the lease and synchronize worker clocks.
     */
    public function __construct(private \PDO $db, private ClockInterface $clock, string $namespace, #[\SensitiveParameter] Secret $key, private int $maxAgeSeconds = self::DEFAULT_MAX_AGE_SECONDS, private int $leaseSeconds = 60, private int $waitSeconds = 10, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(), ?\Closure $monotonicNanoseconds = null, ?\Closure $waitMicroseconds = null)
    {
        $this->ticks = $monotonicNanoseconds ?? static fn(): int => (int) hrtime(true);
        $this->pause = $waitMicroseconds ?? static function (int $us): void {
            usleep($us);
        };
        $this->random = new \Random\Randomizer($engine);
        if ($namespace === '' || strlen($key->expose()) !== 32 || min($maxAgeSeconds, $leaseSeconds, $waitSeconds) < 1 || max($maxAgeSeconds, $leaseSeconds, $waitSeconds) > 2147483647) {
            throw new \InvalidArgumentException('Invalid BFF storage configuration');
        }
        Database::driver($db, 'udibo_bff_sessions');
        $this->binding = hash('sha256', $namespace);
        $this->key = new Secret(hash_hmac('sha256', 'udibo-bff:' . $this->binding, $key->expose(), true));
    }
    /** Maximum age in seconds from login, independent of refresh. */
    public function maxAgeSeconds(): int
    {
        return $this->maxAgeSeconds;
    }
    private function tag(string $name, #[\SensitiveParameter] ?string $value): ?string
    {
        return $value === null ? null : hash_hmac('sha256', $name . ':' . $value, $this->key->expose());
    }
    private readonly \Random\Randomizer $random;
    private function slot(#[\SensitiveParameter] string $cookie): string
    {
        return hash_hmac('sha256', 'session:' . $cookie, $this->key->expose());
    }
    private function now(): int
    {
        return Database::ms($this->clock->now());
    }
    private function cutoff(): int
    {
        return $this->now() - 1000 * $this->maxAgeSeconds;
    }
    /** @param list<int|string|null> $args */
    private function query(string $sql, #[\SensitiveParameter] array $args): \PDOStatement
    {
        Database::check($this->db);
        $statement = $this->db->prepare($sql);
        $statement->execute($args);
        return $statement;
    }
    /** @return array{?string,?string,?string,string} */
    private function fields(string $slot, #[\SensitiveParameter] SessionData $session): array
    {
        $nonce = $this->random->getBytes(24);
        $tokens = $session->tokens;
        $payload = base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(StoredSessionData::fromSession($session)->document()->expose(), $slot, $nonce, $this->key->expose()));
        return [$this->tag('sub', $tokens->subject),$this->tag('sid', $tokens->providerSession?->expose()),$this->tag('refresh', $tokens->refreshToken?->expose()),$payload];
    }
    /** Generate a fresh cookie, persisting only keyed indexes and an authenticated record. */
    public function create(#[\SensitiveParameter] SessionData $session): Secret
    {
        $cookie = Jwk::encode($this->random->getBytes(32));
        $slot = $this->slot($cookie);
        $this->query('DELETE FROM udibo_bff_sessions WHERE binding=? AND created_ms<=?', [$this->binding,$this->cutoff()]);
        $this->query('INSERT INTO udibo_bff_sessions (slot,binding,created_ms,subject_key,sid_key,refresh_key,payload) VALUES (?,?,?,?,?,?,?)', [$slot,$this->binding,Database::ms($session->createdAt),...$this->fields($slot, $session)]);
        return new Secret($cookie);
    }
    /** Authenticate and decrypt an active record. */
    public function read(#[\SensitiveParameter] string $cookie): ?SessionData
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            return null;
        }
        $slot = $this->slot($cookie);
        $encoded = $this->query('SELECT payload FROM udibo_bff_sessions WHERE slot=? AND created_ms>?', [$slot,$this->cutoff()])->fetchColumn();
        if ($encoded === false) {
            return null;
        }
        $bytes = is_string($encoded) ? base64_decode($encoded, true) : false;
        $raw = $bytes === false || strlen($bytes) < 40 ? false : sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($bytes, 24), $slot, substr($bytes, 0, 24), $this->key->expose());
        if ($raw === false) {
            throw new \UnexpectedValueException('Invalid encrypted session');
        }
        $session = (new StoredSessionData(new Secret($raw)))->restore();
        return Database::ms($session->createdAt) > $this->cutoff() ? $session : null;
    }
    /** Replace an active session without changing the original sign-in time. */
    public function update(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $session): Secret
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            throw new SessionUnavailable();
        }
        return $this->write($cookie, $session, null);
    }
    private function write(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $session, ?string $lease): Secret
    {
        $slot = $this->slot($cookie);
        $guard = $lease === null ? '' : ' AND lease_id=? AND lease_until>?';
        $params = $lease === null ? [] : [$lease,$this->now()];
        if ($this->query('UPDATE udibo_bff_sessions SET subject_key=?,sid_key=?,refresh_key=?,payload=? WHERE slot=? AND created_ms=? AND created_ms>?' . $guard, [...$this->fields($slot, $session),$slot,Database::ms($session->createdAt),$this->cutoff(),...$params])->rowCount() !== 1) {
            throw new \RuntimeException('Session or refresh lease expired');
        }
        return new Secret($cookie);
    }
    /** Immediately invalidate the session and any in-flight lease. */
    public function destroy(#[\SensitiveParameter] string $cookie): void
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            return;
        }
        $this->query('DELETE FROM udibo_bff_sessions WHERE slot=?', [$this->slot($cookie)]);
    }
    /** End matching provider sessions for this relying party only. */
    public function destroyByLogout(#[\SensitiveParameter] LogoutTokenSubject $subject): int
    {
        $sid = $this->tag('sid', $subject->sid?->expose());
        $fallback = $sid === null ? 'subject_key=?' : '(sid_key IS NULL AND subject_key=?)';
        return $this->query('DELETE FROM udibo_bff_sessions WHERE binding=? AND (sid_key=? OR ' . $fallback . ')', [$this->binding,$sid,$this->tag('sub', $subject->sub)])->rowCount();
    }
    /** Acquire a fenced session lease without holding a transaction across the HTTP request. */
    public function withRefreshLock(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] \Closure $refresh): mixed
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            throw new SessionUnavailable();
        }
        $slot = $this->slot($cookie);
        $id = bin2hex($this->random->getBytes(32));
        $deadline = ($this->ticks)() + $this->waitSeconds * 1000000000;
        while (true) {
            $now = $this->now();
            if ($this->query('UPDATE udibo_bff_sessions SET lease_id=?,lease_until=? WHERE slot=? AND created_ms>? AND (lease_id IS NULL OR lease_until<=?)', [$id,$now + $this->leaseSeconds * 1000,$slot,$this->cutoff(),$now])->rowCount() === 1) {
                break;
            }
            if ($this->read($cookie) === null) {
                throw new SessionUnavailable();
            }
            if (($this->ticks)() >= $deadline) {
                throw new \RuntimeException('Session unavailable for refresh');
            }
            ($this->pause)(5000);
        }
        $lease = new RefreshLease(fn(#[\SensitiveParameter] SessionData $session): Secret => $this->write($cookie, $session, $id), fn(#[\SensitiveParameter] string $token): bool => $token !== '' && $token !== Secret::PLACEHOLDER && $this->query('DELETE FROM udibo_bff_sessions WHERE slot=? AND lease_id=? AND lease_until>? AND refresh_key=? AND created_ms>?', [$slot,$id,$this->now(),$this->tag('refresh', $token),$this->cutoff()])->rowCount() === 1);
        try {
            return $refresh($lease);
        } finally {
            $lease->close();
            $this->query('UPDATE udibo_bff_sessions SET lease_id=NULL,lease_until=NULL WHERE slot=? AND lease_id=?', [$slot,$id]);
        }
    }
}
