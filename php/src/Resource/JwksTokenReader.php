<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{ClientInterface,ErrorCode,OAuth2Error,Secret,Token,UserInterface};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Crypto\{Jwk,VerificationKey};
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * RFC 9068 reader bound to a trusted issuer, resource audience and JWKS endpoint.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @implements TokenReaderInterface<TClient,TUser>
 */
final class JwksTokenReader implements TokenReaderInterface
{
    /** @internal Default deadline of one key set fetch. */
    public const FETCH_TIMEOUT_MS = 5000;

    /** @var list<\stdClass> */
    private array $keys = [];
    private ?int $attempt = null;
    private ?int $loaded = null;
    /** @var list<string> */
    private readonly array $algorithms;

    /**
     * A key set fetch is refused after $fetchTimeoutMs, or the ClientHttp deadline if that is shorter.
     * A PSR-18 transport cannot be interrupted, so give it a timeout no longer than this.
     * A failed refresh never extends key lifetime.
     * @param TokenProjection<TClient,TUser> $projection Application claim mappers.
     * @param list<string>|null $algorithms Optional subset of supported signing algorithms.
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
        $now = $this->clock->now()->getTimestamp();
        if ($this->attempt === null || $now - $this->attempt >= $this->minFetchIntervalSeconds) {
            $this->attempt = $now;
            try {
                $doc = $this->http->json($this->http->request('GET', $this->jwksUri), $this->fetchTimeoutMs);
                if (!is_array($doc->keys ?? null) || count($doc->keys) > 128) {
                    throw new \UnexpectedValueException('Invalid public key set');
                }
                $this->keys = array_values(array_filter($doc->keys, static fn(mixed $key): bool => $key instanceof \stdClass));
                $this->loaded = $this->clock->now()->getTimestamp();
                return true;
            } catch (\Throwable $failure) {
                // Only the original successful load sets the stale deadline.
            }
        }
        if ($this->loaded === null || $this->clock->now()->getTimestamp() - $this->loaded > $this->maxStaleSeconds) {
            throw OAuth2Error::upstream(ErrorCode::TemporarilyUnavailable, previous: $failure ?? null);
        }
        return false;
    }
}
