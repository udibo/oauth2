<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{Expiry, Secret};
use Udibo\OAuth2\Crypto\{Jwk, VerificationKey};

/** @internal Validate an ID token using only the configured issuer's public key set. */
final readonly class IdTokenVerifier
{
    public function __construct(private ClientHttp $http, private ClockInterface $clock, private string $issuer, private string $clientId, private ?\Psr\SimpleCache\CacheInterface $cache = null) {}

    /** @param list<string>|null $algorithms */
    public function subject(#[\SensitiveParameter] Secret $token, string $jwksUri, ?string $expected, ?array $algorithms): string
    {
        $segments = explode('.', $token->expose(), 4);
        if (count($segments) !== 3 || $segments[2] === '') {
            throw new \UnexpectedValueException('Expected a signed ID token');
        }
        $header = json_decode(Jwk::decode($segments[0]), depth: 32, flags: JSON_THROW_ON_ERROR);
        if (!$header instanceof \stdClass || !is_string($header->alg ?? null)
            || !in_array($header->alg, ['RS256','ES256'], true)
            || ($algorithms !== null && !in_array($header->alg, $algorithms, true))
            || (property_exists($header, 'typ') && (!is_string($header->typ) || !in_array(strtolower($header->typ), ['jwt','application/jwt'], true)))
            || (property_exists($header, 'kid') && !is_string($header->kid))) {
            throw new \UnexpectedValueException('Unsupported ID token header');
        }
        $slot = hash('sha256', json_encode(['id-key-v1',$this->issuer,$jwksUri,$header->alg,$header->kid ?? null], JSON_THROW_ON_ERROR));
        $cached = $this->cache?->get($slot);
        if (is_string($cached)) {
            $entry = json_decode($cached, depth: 32, flags: JSON_THROW_ON_ERROR);
            if ($entry instanceof \stdClass && is_int($entry->until ?? null) && $entry->until > $this->clock->now()->getTimestamp()) {
                $subject = $this->check($token, $header, [$entry->key ?? null], $expected, null);
                if ($subject !== null) {
                    return $subject;
                }
            }
        }
        $jwks = $this->http->json($this->http->request('GET', $jwksUri));
        if (!is_array($jwks->keys ?? null) || count($jwks->keys) > 128) {
            throw new \UnexpectedValueException('Invalid issuer key set');
        }
        return $this->check($token, $header, $jwks->keys, $expected, $slot) ?? throw new \UnexpectedValueException('Unverified ID token');
    }

    /** @param array<array-key,mixed> $keys */
    private function check(#[\SensitiveParameter] Secret $token, \stdClass $header, array $keys, ?string $expected, ?string $slot): ?string
    {
        $instant = $this->clock->now();
        $verificationClock = new class ($instant) implements ClockInterface {
            public function __construct(private readonly \DateTimeImmutable $now) {}
            public function now(): \DateTimeImmutable
            {
                return $this->now->modify('-120 seconds');
            }
        };
        foreach ($keys as $jwk) {
            if (!$jwk instanceof \stdClass || (isset($header->kid) && ($jwk->kid ?? null) !== $header->kid)) {
                continue;
            }
            try {
                $key = new VerificationKey($jwk, is_string($header->alg) ? $header->alg : throw new \LogicException());
            } catch (\InvalidArgumentException) {
                continue;
            }
            $claims = $key->verify($token, $verificationClock);
            if ($claims !== null) {
                $subject = $this->validate($claims, $expected, $instant->getTimestamp());
                if ($slot !== null && $this->cache !== null) {
                    $public = array_intersect_key((array) $jwk, array_flip(['kty','kid','alg','use','key_ops','crv','x','y','n','e']));
                    $this->cache->set($slot, json_encode(['until' => $instant->getTimestamp() + 300,'key' => $public], JSON_THROW_ON_ERROR), 300);
                }
                return $subject;
            }
        }
        return null;
    }

    private function validate(\stdClass $claims, ?string $expected, int $now): string
    {
        $aud = is_array($claims->aud ?? null) ? $claims->aud : [$claims->aud ?? null];
        if (($claims->iss ?? null) !== $this->issuer || !is_string($claims->sub ?? null) || $claims->sub === ''
            || ($expected !== null && $claims->sub !== $expected)
            || !in_array($this->clientId, $aud, true) || count(array_filter($aud, 'is_string')) !== count($aud)
            || ((count($aud) > 1 || property_exists($claims, 'azp')) && ($claims->azp ?? null) !== $this->clientId)
            || !is_int($claims->iat ?? null) || $claims->iat > $now + 120
            || (property_exists($claims, 'nbf') && (!is_int($claims->nbf) || $claims->nbf > $now + 120))
            || Expiry::jwt($claims->exp ?? null, $now, skewSeconds: 120)) {
            throw new \UnexpectedValueException('ID token claim mismatch');
        }
        return $claims->sub;
    }
}
