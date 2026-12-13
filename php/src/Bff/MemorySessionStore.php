<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Store\Database;
use Revolt\EventLoop\{Driver,Suspension};
use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Client\LogoutTokenSubject;
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Secret;

/** In-process sessions for one relying party. Use PDO when requests can land on different workers. */
final class MemorySessionStore implements BoundedSessionStoreInterface, RefreshLockStoreInterface, BackchannelLogoutStoreInterface
{
    /** @var array<string,StoredSessionData> */
    private array $sessions = [];
    /** @var array<string,\Fiber<mixed,mixed,mixed,mixed>|null> */
    private array $busy = [];
    /** @var array<string,array<int,Suspension<mixed>>> */
    private array $waiters = [];
    /** Use an absolute expiry even when the browser retains an old cookie. */
    public function __construct(private readonly ClockInterface $clock, private readonly int $maxAgeSeconds = self::DEFAULT_MAX_AGE_SECONDS, private readonly ?Driver $driver = null, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        $this->random = new \Random\Randomizer($engine);
        if ($maxAgeSeconds <= 0 || $maxAgeSeconds > 2147483647) {
            throw new \InvalidArgumentException('Expected a positive session lifetime');
        }
    }
    /** Maximum duration from sign-in. */
    public function maxAgeSeconds(): int
    {
        return $this->maxAgeSeconds;
    }
    private readonly \Random\Randomizer $random;
    private function slot(#[\SensitiveParameter] string $cookie): string
    {
        return hash('sha256', $cookie);
    }
    /** Generate a fresh opaque 256-bit identifier. */
    public function create(#[\SensitiveParameter] SessionData $session): Secret
    {
        $cookie = Jwk::encode($this->random->getBytes(32));
        $this->sessions[$this->slot($cookie)] = StoredSessionData::fromSession($session);
        return new Secret($cookie);
    }
    /** Return a snapshot with independent user claims. */
    public function read(#[\SensitiveParameter] string $cookie): ?SessionData
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            return null;
        }
        $slot = $this->slot($cookie);
        $record = $this->sessions[$slot] ?? null;
        $session = $record?->restore();
        if ($session !== null && Database::ms($this->clock->now()) - Database::ms($session->createdAt) >= 1000 * $this->maxAgeSeconds) {
            unset($this->sessions[$slot]);
            return null;
        }
        return $session;
    }
    /** Replace only an existing session without extending its lifetime. */
    public function update(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $session): Secret
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            throw new SessionUnavailable();
        }
        if ($this->read($cookie)?->createdAt->format('U.v') !== $session->createdAt->format('U.v')) {
            throw new \RuntimeException('Session no longer active or start time changed');
        }
        $this->sessions[$this->slot($cookie)] = StoredSessionData::fromSession($session);
        return new Secret($cookie);
    }
    /** End a session even if a refresh is running. */
    public function destroy(#[\SensitiveParameter] string $cookie): void
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            return;
        }
        unset($this->sessions[$this->slot($cookie)]);
    }
    /** Match against the provider identity independently of browser-visible claims. */
    public function destroyByLogout(#[\SensitiveParameter] LogoutTokenSubject $subject): int
    {
        $count = 0;
        foreach ($this->sessions as $slot => $record) {
            $tokens = $record->restore()->tokens;
            if ($subject->matches($tokens->subject, $tokens->providerSession)) {
                unset($this->sessions[$slot]);
                ++$count;
            }
        }
        return $count;
    }
    /** Serialize refreshes per cookie. Pass a Revolt driver when refresh can suspend in a Fiber.
     * @throws \Throwable Propagates the callback failure after waking waiters.
     */
    public function withRefreshLock(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] \Closure $refresh): mixed
    {
        if ($cookie === '' || $cookie === Secret::PLACEHOLDER) {
            throw new SessionUnavailable();
        }
        $slot = $this->slot($cookie);
        while (array_key_exists($slot, $this->busy)) {
            if ($this->busy[$slot] === \Fiber::getCurrent()) {
                throw new \LogicException('Recursive session refresh');
            }
            if ($this->driver === null) {
                throw new \LogicException('Install revolt/event-loop and supply a driver for concurrent Fibers');
            }
            $waiter = $this->driver->getSuspension();
            $id = spl_object_id($waiter);
            $this->waiters[$slot][$id] = $waiter;
            try {
                $waiter->suspend();
            } finally {
                unset($this->waiters[$slot][$id]);
            }
        }
        if ($this->read($cookie) === null) {
            throw new SessionUnavailable();
        }
        $this->busy[$slot] = \Fiber::getCurrent();
        $lease = new RefreshLease(fn(#[\SensitiveParameter] SessionData $session): Secret => $this->update($cookie, $session), function (#[\SensitiveParameter] string $token) use ($cookie): bool {
            if ($this->read($cookie)?->tokens->refreshToken?->matches($token) !== true) {
                return false;
            }
            $this->destroy($cookie);
            return true;
        });
        try {
            return $refresh($lease);
        } finally {
            $lease->close();
            unset($this->busy[$slot]);
            $pending = $this->waiters[$slot] ?? [];
            unset($this->waiters[$slot]);
            foreach ($pending as $pendingWaiter) {
                try {
                    $pendingWaiter->resume();
                } catch (\Error) {
                    continue;
                }
            }
        }
    }
}
