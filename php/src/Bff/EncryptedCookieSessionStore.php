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
    /** Maximum lifetime of each authenticated cookie from issuance. */
    public function maxAgeSeconds(): int
    {
        return $this->maxAgeSeconds;
    }
    /** Seal the session, omitting a large logout hint only if necessary. */
    public function create(#[\SensitiveParameter] SessionData $session): Secret
    {
        $tokens = $session->tokens;
        $data = [
            'tokens' => array_filter([
                'accessToken' => $tokens->accessToken->expose(),
                'tokenType' => $tokens->tokenType,
                'accessTokenExpiresAt' => $tokens->accessTokenExpiresAt === null ? null : Database::ms($tokens->accessTokenExpiresAt),
                'scope' => $tokens->scope,
                'idToken' => $tokens->idToken?->expose(),
            ], static fn(mixed $v): bool => $v !== null),
            'createdAt' => Database::ms($session->createdAt),
            'updatedAt' => Database::ms($session->updatedAt),
            'refreshToken' => $tokens->refreshToken?->expose(),
            'sid' => $tokens->providerSession?->expose(),
            'sub' => $tokens->subject,
            'user' => $session->userClaims(),
            'iss' => $session->issuer,
        ];
        $envelope = ['issuedAt' => Database::ms($this->clock->now()), 'data' => array_filter($data, static fn(mixed $v): bool => $v !== null)];
        $value = $this->cipher->seal(new Secret(json_encode($envelope, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)));
        if (strlen($value->expose()) <= 3800) {
            return $value;
        }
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
        $data = $document->data ?? null;
        $issued = $document->issuedAt ?? null;
        if (!$data instanceof \stdClass || !is_int($issued) || Database::ms($this->clock->now()) - $issued > $this->maxAgeSeconds * 1000) {
            return null;
        }
        $tokens = $data->tokens ?? null;
        if (!$tokens instanceof \stdClass) {
            return null;
        }
        $user = $data->user ?? null;
        $expires = $tokens->accessTokenExpiresAt ?? null;
        if (!is_int($data->createdAt ?? null) || !is_int($data->updatedAt ?? null)
            || !is_string($tokens->accessToken ?? null) || $tokens->accessToken === '' || !is_string($tokens->tokenType ?? null)
            || ($expires !== null && !is_int($expires)) || ($user !== null && !$user instanceof \stdClass)) {
            return null;
        }
        try {
            $bundle = new TokenBundle(
                new Secret($tokens->accessToken),
                $tokens->tokenType,
                $expires === null ? null : Database::instant($expires),
                self::text($tokens->scope ?? null),
                self::secret($data->refreshToken ?? null),
                self::secret($tokens->idToken ?? null),
                self::text($data->sub ?? null),
                self::secret($data->sid ?? null),
            );
            return new SessionData($bundle, Database::instant($data->createdAt), Database::instant($data->updatedAt), $user, self::text($data->iss ?? null));
        } catch (\InvalidArgumentException|\UnexpectedValueException) {
            return null;
        }
    }

    private static function text(#[\SensitiveParameter] mixed $value): ?string
    {
        return $value === null || is_string($value) ? $value : throw new \UnexpectedValueException('Invalid cookie field');
    }

    private static function secret(#[\SensitiveParameter] mixed $value): ?Secret
    {
        $text = self::text($value);
        return $text === null ? null : new Secret($text);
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
