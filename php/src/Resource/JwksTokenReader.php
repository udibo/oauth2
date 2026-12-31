<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\{ClientInterface,ErrorCode,OAuth2Error,Secret,Token,UserInterface};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Crypto\{Jwk,VerificationKey,VerificationKeys};
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * RFC 9068 reader bound to a trusted issuer, resource audience and JWKS endpoint.
 *
 * The keys live in this object unless you supply $jwksCache. PHP-FPM builds a new object for each request, so
 * without the cache every request fetches the key set first and is refused while the key endpoint is down.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements TokenReaderInterface<TClient,TUser>
 */
final class JwksTokenReader implements TokenReaderInterface
{
    /** @internal Default deadline of one key set fetch. */
    public const FETCH_TIMEOUT_MS = 5000;
    private const MAX_KEYS = 128;
    private const MAX_ENTRY_BYTES = 2 * ClientHttp::MAX_KEY_SET_BYTES;
    private const MAX_DOUBLINGS = 30;

    /** @var list<\stdClass> */
    private array $keys = [];
    private ?int $attempt = null;
    private ?int $loaded = null;
    private int $wait;
    private int $failures = 0;
    private readonly string $keySlot;
    private readonly string $attemptSlot;
    /** @var list<string> */
    private readonly array $algorithms;

    /**
     * A key set fetch is refused after $fetchTimeoutMs, or the ClientHttp deadline if that is shorter.
     * A PSR-18 transport cannot be interrupted, so give it a timeout no longer than this.
     * A failed refresh never extends key lifetime.
     * @param TokenProjection<TClient,TUser> $projection Application claim mappers.
     * @param list<string>|null $algorithms Optional subset of supported signing algorithms.
     * @param CacheInterface|null $jwksCache Issuer keys and fetch times shared by every worker, never tokens. The key
     *     ages and the fetch interval then hold across requests. While no worker has usable keys, a failed fetch is
     *     retried after 1, 2, 4 and more seconds, up to $minFetchIntervalSeconds. Anyone who can write to this cache
     *     can sign tokens the reader accepts, so use one only your application can write. The reader fetches as it
     *     does without a cache when its keys are missing or malformed or the cache throws.
     */
    public function __construct(
        private readonly ClientHttp $http,
        private readonly ClockInterface $clock,
        private readonly string $issuer,
        private readonly string $audience,
        private readonly string $jwksUri,
        private readonly TokenProjection $projection,
        ?array $algorithms = null,
        private readonly int $clockSkewSeconds = 30,
        private readonly int $cacheAgeSeconds = 600,
        private readonly int $maxStaleSeconds = 86400,
        private readonly int $minFetchIntervalSeconds = 30,
        private readonly int $fetchTimeoutMs = self::FETCH_TIMEOUT_MS,
        private readonly ?CacheInterface $jwksCache = null,
    ) {
        ClientHttp::endpoint($jwksUri);
        $supported = ['RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512'];
        if (PHP_VERSION_ID >= 80400 && OPENSSL_VERSION_NUMBER >= 0x30500000) {
            array_push($supported, 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87');
        }
        if ($maxStaleSeconds < $minFetchIntervalSeconds || $issuer === '' || $audience === '' || $algorithms === [] || $fetchTimeoutMs <= 0 || min($clockSkewSeconds, $cacheAgeSeconds, $maxStaleSeconds, $minFetchIntervalSeconds) < 0) {
            throw new \InvalidArgumentException('Invalid issuer, audience, algorithms or key cache policy');
        }
        $allowed = [];
        foreach ($algorithms ?? $supported as $name) {
            if (!in_array($name, $supported, true)) {
                throw new \InvalidArgumentException('Unsupported verification algorithm');
            }
            $allowed[] = $name;
        }
        $this->algorithms = $allowed;
        $this->wait = $minFetchIntervalSeconds;
        $source = $jwksCache === null ? '' : json_encode([$issuer,$jwksUri], JSON_THROW_ON_ERROR);
        $this->keySlot = hash('sha256', 'access-token-keys-v1' . $source);
        $this->attemptSlot = hash('sha256', 'access-token-attempt-v1' . $source);
    }

    /** @return Token<TClient,TUser>|null Authenticated access claims for the configured resource. */
    public function getToken(#[\SensitiveParameter] string $accessToken): ?Token
    {
        $parts = explode('.', $accessToken, 4);
        if (count($parts) !== 3) {
            return null;
        }
        try {
            $header = json_decode(Jwk::decode($parts[0]), depth: 32, flags: JSON_THROW_ON_ERROR);
        } catch (\InvalidArgumentException|\JsonException) {
            return null;
        }
        if (!$header instanceof \stdClass || !is_string($header->alg ?? null) || !in_array($header->alg, $this->algorithms, true)
            || !is_string($header->typ ?? null) || !in_array(strtolower($header->typ), ['at+jwt','application/at+jwt'], true)
            || (property_exists($header, 'kid') && !is_string($header->kid))) {
            return null;
        }
        $this->restoreKeys();
        $now = $this->clock->now()->getTimestamp();
        if ($this->loaded === null || $now - $this->loaded > $this->cacheAgeSeconds || $now - $this->loaded > $this->maxStaleSeconds) {
            $this->refresh();
        }
        $token = new Secret($accessToken);
        foreach ([false,true] as $retried) {
            $matched = false;
            foreach ($this->keys as $jwk) {
                if (isset($header->kid) && ($jwk->kid ?? null) !== $header->kid) {
                    continue;
                }
                try {
                    $key = new VerificationKey($jwk, $header->alg);
                } catch (\InvalidArgumentException) {
                    continue;
                }
                $matched = true;
                $claims = $key->accessToken($token, $this->clock, $this->issuer, $this->audience, $this->clockSkewSeconds);
                if ($claims !== null) {
                    return $this->projection->from($accessToken, $claims, true);
                }
            }
            if ($retried || ($matched && isset($header->kid)) || !$this->refresh()) {
                break;
            }
        }
        return null;
    }

    private function refresh(): bool
    {
        $this->restoreAttempt();
        $now = $this->clock->now()->getTimestamp();
        // The two cache entries can be evicted separately, so missing keys end a wait that no failure caused.
        $evicted = $this->jwksCache !== null && $this->failures === 0 && !$this->usable($now);
        if ($this->attempt === null || $evicted || $now - $this->attempt >= $this->wait) {
            $this->attempt = $now;
            $this->claim($now);
            try {
                $doc = $this->http->json($this->http->request('GET', $this->jwksUri), $this->fetchTimeoutMs);
                if (!is_array($doc->keys ?? null) || count($doc->keys) > self::MAX_KEYS) {
                    throw new \UnexpectedValueException('Invalid public key set');
                }
                $this->accept($doc->keys, $now);
                return true;
            } catch (\Throwable $failure) {
                // Only the original successful load sets the stale deadline.
            }
            if ($this->recover()) {
                return true;
            }
        }
        if (!$this->usable($this->clock->now()->getTimestamp())) {
            throw OAuth2Error::upstream(ErrorCode::TemporarilyUnavailable, previous: $failure ?? null);
        }
        return false;
    }

    private function usable(int $now): bool
    {
        return $this->loaded !== null && $now - $this->loaded <= $this->maxStaleSeconds;
    }

    /** Let one worker refresh while the others keep their keys or fail fast. The first fetch is never held back. */
    private function claim(int $now): void
    {
        if ($this->jwksCache === null || (!$this->usable($now) && $this->failures === 0)) {
            return;
        }
        $this->wait = $this->usable($now) ? $this->minFetchIntervalSeconds
            : min($this->minFetchIntervalSeconds, intdiv($this->fetchTimeoutMs - 1, 1000) + 1);
        $this->saveAttempt();
    }

    /** @param array<array-key,mixed> $keys */
    private function accept(array $keys, int $started): void
    {
        $this->wait = $this->minFetchIntervalSeconds;
        $this->failures = 0;
        if ($this->jwksCache === null) {
            $this->keys = array_values(array_filter($keys, static fn(mixed $key): bool => $key instanceof \stdClass));
            $this->loaded = $this->clock->now()->getTimestamp();
            return;
        }
        $this->keys = VerificationKeys::publicOnly($keys, 'pub');
        $this->loaded = $started;
        if (($this->sharedKeys()['loaded'] ?? 0) <= $started) {
            $this->write($this->keySlot, ['keys' => $this->keys,'loaded' => $started]);
            $this->saveAttempt();
        }
    }

    /** Use keys another worker loaded during a failed fetch, or share when to try again. */
    private function recover(): bool
    {
        if ($this->jwksCache === null) {
            return false;
        }
        $loaded = $this->loaded;
        $failures = $this->failures;
        $this->restoreKeys();
        $this->restoreAttempt();
        $now = $this->clock->now()->getTimestamp();
        if ($this->usable($now)) {
            return $this->loaded !== $loaded;
        }
        // Overlapping fetches that fail together are one failure.
        if ($this->failures > $failures) {
            return false;
        }
        $this->attempt = $now;
        $this->wait = min($this->minFetchIntervalSeconds, 1 << $this->failures);
        $this->failures = min($this->failures + 1, self::MAX_DOUBLINGS);
        $this->saveAttempt();
        return false;
    }

    private function restoreKeys(): void
    {
        $saved = $this->sharedKeys();
        if ($saved !== null && $saved['loaded'] >= ($this->loaded ?? 0)) {
            $this->keys = $saved['keys'];
            $this->loaded = $saved['loaded'];
        }
    }

    private function restoreAttempt(): void
    {
        $doc = $this->read($this->attemptSlot);
        $attempt = $doc->attempt ?? null;
        $wait = $doc->wait ?? null;
        $failures = $doc->failures ?? null;
        if (!$this->isPast($attempt) || !is_int($wait) || !is_int($failures) || min($wait, $failures) < 0 || $attempt < ($this->attempt ?? 0)) {
            return;
        }
        $this->attempt = $attempt;
        $this->wait = min($wait, $this->minFetchIntervalSeconds);
        $this->failures = min($failures, self::MAX_DOUBLINGS);
    }

    /** @return array{keys:list<\stdClass>,loaded:int}|null */
    private function sharedKeys(): ?array
    {
        $doc = $this->read($this->keySlot);
        $keys = $doc->keys ?? null;
        $loaded = $doc->loaded ?? null;
        return is_array($keys) && count($keys) <= self::MAX_KEYS && $this->isPast($loaded)
            ? ['keys' => VerificationKeys::publicOnly($keys, 'pub'),'loaded' => $loaded] : null;
    }

    /** @phpstan-assert-if-true int $time */
    private function isPast(mixed $time): bool
    {
        return is_int($time) && $time >= 0 && $time - $this->clock->now()->getTimestamp() <= $this->clockSkewSeconds;
    }

    private function saveAttempt(): void
    {
        $this->write($this->attemptSlot, ['attempt' => $this->attempt,'wait' => $this->wait,'failures' => $this->failures]);
    }

    private function read(string $slot): ?\stdClass
    {
        try {
            $saved = $this->jwksCache?->get($slot);
            $doc = is_string($saved) && strlen($saved) <= self::MAX_ENTRY_BYTES ? json_decode($saved, depth: 64, flags: JSON_THROW_ON_ERROR) : null;
            return $doc instanceof \stdClass ? $doc : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /** @param array<string,mixed> $entry */
    private function write(string $slot, array $entry): void
    {
        try {
            $this->jwksCache?->set($slot, json_encode($entry, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), max(1, $this->maxStaleSeconds));
        } catch (\Throwable) {
            // The object still holds the entry when the cache cannot.
        }
    }
}
