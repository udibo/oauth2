<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Client\TokenBundle;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\Database;

/** Stateless encrypted sessions. Clearing a cookie cannot invalidate a retained copy. Use a server-side store for revocation and refresh locks. */
final readonly class EncryptedCookieSessionStore implements BoundedSessionStoreInterface
{
    private CookieCipher $cipher;
    /**
     * Use independent application contexts and a random key with 32 bytes of entropy.
     * @param Secret|list<Secret> $keys Current key first, then any previous decryption keys.
     */
    public function __construct(#[\SensitiveParameter] Secret|array $keys, string $keyContext, private ClockInterface $clock, private int $maxAgeSeconds = self::DEFAULT_MAX_AGE_SECONDS, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        if ($maxAgeSeconds < 1 || $maxAgeSeconds > 2147483647) {
            throw new \InvalidArgumentException('Invalid session lifetime');
        }
        $this->cipher = new CookieCipher($keys, 'session', $keyContext, $engine);
    }
    /** Maximum lifetime measured from the original sign-in. */
    public function maxAgeSeconds(): int
    {
        return $this->maxAgeSeconds;
    }
    /** Seal the session, omitting a large logout hint only if necessary. */
    public function create(#[\SensitiveParameter] SessionData $session): Secret
    {
        $value = $this->cipher->seal(StoredSessionData::fromSession($session)->document());
        if (strlen($value->expose()) <= 3800) {
            return $value;
        }
        $tokens = $session->tokens;
        if ($tokens->idToken === null) {
            throw new SessionCookieTooLarge();
        }
        $reduced = new TokenBundle($tokens->accessToken, $tokens->tokenType, $tokens->accessTokenExpiresAt, $tokens->scope, $tokens->refreshToken, null, $tokens->subject, $tokens->providerSession);
        return $this->create(new SessionData($reduced, $session->createdAt, $session->updatedAt, $session->user, $session->issuer));
    }
    /** Open a current or previous key cookie, treating tampered or expired values as signed out. */
    public function read(#[\SensitiveParameter] string $cookie): ?SessionData
    {
        $document = $this->cipher->open($cookie);
        if ($document === null) {
            return null;
        }
        $session = (new StoredSessionData($document))->restore();
        return Database::ms($this->clock->now()) - Database::ms($session->createdAt) < 1000 * $this->maxAgeSeconds ? $session : null;
    }
    /** Re-seal an active session with the current key. */
    public function update(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $session): Secret
    {
        if ($this->read($cookie)?->createdAt->format('U.v') !== $session->createdAt->format('U.v')) {
            throw new SessionUnavailable();
        }
        return $this->create($session);
    }
    /** Stateless storage has no server record. The handler expires the browser cookie. */
    public function destroy(#[\SensitiveParameter] string $cookie): void {}
}
