<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\{Expiry,Secret};
use Udibo\OAuth2\Crypto\{VerificationKey,Jwk};
use Udibo\OAuth2\Store\Database;

/** @internal Signature verification and key rotation shared by external OpenID providers. */
final class ExternalIdTokens
{
    private const COOLDOWN_MS = 30000;

    private const TTL_MS = 3600000;

    private ?string $slot = null;
    private ?string $snapshot = null;
    public function __construct(private readonly string $provider, private readonly string $clientId, private readonly ExternalHttp $http, private readonly ClockInterface $clock, private readonly int $tolerance, private readonly AzpPolicy $azp, private readonly ?CacheInterface $cache = null)
    {
        if ($tolerance < 0 || $clientId === '') {
            throw new ExternalAuthError($provider, ExternalAuthErrorCode::Configuration);
        }
    }
    private function fail(): never
    {
        throw new ExternalAuthError($this->provider, ExternalAuthErrorCode::ProviderError, true, 'ID token verification failed. Check issuer, client ID, signing keys and clock.');
    }
    /** @param list<\stdClass> $keys */
    private function save(string $slot, int $fetched, int $attempt, array $keys): void
    {
        $this->slot = $slot;
        $this->snapshot = json_encode(['fetched' => $fetched,'attempt' => $attempt,'keys' => $keys], JSON_THROW_ON_ERROR);
        $this->cache?->set($slot, $this->snapshot, intdiv(self::TTL_MS, 1000));
    }
    /**
     * @param list<\stdClass> $keys
     * @return array{\stdClass,\stdClass}|null Claims and the key that verified them.
     */
    private function check(array $keys, ?string $kid, string $alg, #[\SensitiveParameter] Secret $jwt, \DateTimeImmutable $now): ?array
    {
        $clock = new class ($now->modify('-' . $this->tolerance . ' seconds')) implements ClockInterface {
            public function __construct(private readonly \DateTimeImmutable $time) {}
            public function now(): \DateTimeImmutable
            {
                return $this->time;
            }
        };
        foreach ($keys as $jwk) {
            if ($kid !== null && ($jwk->kid ?? null) !== $kid) {
                continue;
            }
            try {
                $key = new VerificationKey($jwk, $alg);
            } catch (\InvalidArgumentException) {
                continue;
            }
            $result = $key->verify($jwt, $clock);
            if ($result !== null) {
                return [$result,$jwk];
            }
        }
        return null;
    }
    /** @return list<\stdClass> */
    private function keys(mixed $keys): array
    {
        if (!is_array($keys) || !array_is_list($keys) || count($keys) > 128) {
            $this->fail();
        }
        $public = [];
        foreach ($keys as $key) {
            if (!$key instanceof \stdClass || array_intersect(['k','d','priv','p','q','dp','dq','qi','oth'], array_keys((array) $key)) !== []) {
                continue;
            }
            $public[] = (object) array_intersect_key((array) $key, array_flip(['kid','alg','kty','crv','use','key_ops','x','y','n','e','issuer']));
        }
        return $public;
    }
    /** @return array{\stdClass,\stdClass} */
    private function verified(#[\SensitiveParameter] Secret $jwt, string $issuer, string $url, bool $apple, bool $microsoft): array
    {
        $parts = explode('.', $jwt->expose(), 4);
        if (count($parts) !== 3 || $parts[2] === '') {
            $this->fail();
        }
        $header = json_decode(Jwk::decode($parts[0]), depth: 16, flags: JSON_THROW_ON_ERROR);
        if (!$header instanceof \stdClass || !is_string($header->alg ?? null) || !in_array($header->alg, $apple ? ['RS256'] : ['RS256','ES256'], true)
            || property_exists($header, 'crit') || property_exists($header, 'b64')
            || (property_exists($header, 'typ') && (!is_string($header->typ) || !in_array(strtolower($header->typ), ['jwt','application/jwt'], true)))
            || (property_exists($header, 'kid') && !is_string($header->kid)) || (($apple || $microsoft) && ($header->kid ?? '') === '')) {
            $this->fail();
        }
        $kid = is_string($header->kid ?? null) ? $header->kid : null;
        $slot = hash('sha256', json_encode(['external-jwks-v1',$issuer,$url], JSON_THROW_ON_ERROR));
        $now = $this->clock->now();
        $ms = Database::ms($now);
        $saved = $this->cache?->get($slot) ?? ($this->slot === $slot ? $this->snapshot : null);
        $keys = [];
        $fetched = 0;
        if (is_string($saved)) {
            $doc = json_decode($saved, depth: 32, flags: JSON_THROW_ON_ERROR);
            if (!$doc instanceof \stdClass || !is_int($doc->fetched ?? null) || !is_int($doc->attempt ?? null)) {
                $this->fail();
            }
            if ($doc->fetched <= $ms && $ms - $doc->fetched < self::TTL_MS) {
                $keys = $this->keys($doc->keys ?? null);
                $fetched = $doc->fetched;
                $claims = $this->check($keys, $kid, $header->alg, $jwt, $now);
                if ($claims !== null) {
                    return $claims;
                }
            }
            if ($ms - $doc->attempt < self::COOLDOWN_MS) {
                $this->fail();
            }
        }
        $this->save($slot, $fetched, $ms, $keys);
        $jwks = $this->http->json($url, limit: \Udibo\OAuth2\Client\ClientHttp::MAX_KEY_SET_BYTES);
        if (!$jwks instanceof \stdClass) {
            $this->fail();
        }
        $keys = $this->keys($jwks->keys ?? null);
        $completed = $this->clock->now();
        $this->save($slot, Database::ms($completed), Database::ms($completed), $keys);
        return $this->check($keys, $kid, $header->alg, $jwt, $completed) ?? $this->fail();
    }
    public function claims(#[\SensitiveParameter] Secret $token, string $issuer, string $jwksUri, #[\SensitiveParameter] ?Secret $nonce, bool $apple = false, bool $microsoft = false): \stdClass
    {
        try {
            [$claims,$key] = $this->verified($token, $issuer, $jwksUri, $apple, $microsoft);
        } catch (\Throwable) {
            $this->fail();
        }
        if ($microsoft) {
            $issuer = MicrosoftProvider::issuerFor($claims->tid ?? null);
        }
        $aud = is_array($claims->aud ?? null) ? $claims->aud : [$claims->aud ?? null];
        $now = $this->clock->now()->getTimestamp();
        if (($claims->iss ?? null) !== $issuer || !is_string($claims->sub ?? null) || $claims->sub === '' || !in_array($this->clientId, $aud, true) || count(array_filter($aud, 'is_string')) !== count($aud)
            || ($this->azp === AzpPolicy::Conditional && (count($aud) > 1 || property_exists($claims, 'azp')) && ($claims->azp ?? null) !== $this->clientId)
            || !is_int($claims->iat ?? null) || $claims->iat > $now + $this->tolerance
            || (property_exists($claims, 'nbf') && (!is_int($claims->nbf) || $claims->nbf > $now + $this->tolerance))
            || Expiry::jwt($claims->exp ?? null, $now, skewSeconds: $this->tolerance)) {
            $this->fail();
        }
        if ($nonce !== null && (!is_string($claims->nonce ?? null) || !$nonce->matches($claims->nonce))) {
            throw new ExternalAuthError($this->provider, ExternalAuthErrorCode::NonceMismatch, true);
        }
        if ($microsoft && !in_array($key->issuer ?? null, [MicrosoftProvider::TEMPLATE,$issuer], true)) {
            $this->fail();
        }
        return $claims;
    }
}
