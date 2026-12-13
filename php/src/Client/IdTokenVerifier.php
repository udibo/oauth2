<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{Expiry, Secret};
use Udibo\OAuth2\Crypto\{Jwk, VerificationKey};

/** @internal Validate an ID token using only the configured issuer's public key set. */
final readonly class IdTokenVerifier
{
    private const MAX_SID_UNITS = 512;
    private const CLOCK_TOLERANCE_SECONDS = 120;

    public function __construct(private ClientHttp $http, private ClockInterface $clock, private string $issuer, private string $clientId, private ?\Psr\SimpleCache\CacheInterface $cache = null) {}

    /** @param list<string>|null $algorithms
     * @return array{\stdClass,non-empty-string}
     */
    public function claims(#[\SensitiveParameter] Secret $token, string $jwksUri, ?array $algorithms): array
    {
        $claims = $this->verified($token, $jwksUri, $algorithms, false);
        if (!is_string($claims->sub ?? null) || $claims->sub === '') {
            throw new \UnexpectedValueException('Missing ID token subject');
        }
        return [$claims,$claims->sub];
    }

    /** @param list<string>|null $algorithms */
    public function subject(#[\SensitiveParameter] Secret $token, string $jwksUri, ?string $expected, ?array $algorithms): string
    {
        return $this->identity($token, $jwksUri, $expected, $algorithms)[0];
    }

    /**
     * @param list<string>|null $algorithms
     * @return array{string,?Secret}
     */
    public function identity(#[\SensitiveParameter] Secret $token, string $jwksUri, ?string $expected, ?array $algorithms): array
    {
        [$claims,$subject] = $this->claims($token, $jwksUri, $algorithms);
        if ($expected !== null && $subject !== $expected) {
            throw new \UnexpectedValueException('ID token subject mismatch');
        }
        $sid = $claims->sid ?? null;
        return [$subject,is_string($sid) && $sid !== '' && strlen(mb_convert_encoding($sid, 'UTF-16LE', 'UTF-8')) <= 2 * self::MAX_SID_UNITS ? new Secret($sid) : null];
    }

    /** @param list<string>|null $algorithms */
    public function logout(#[\SensitiveParameter] Secret $token, string $jwksUri, ?array $algorithms, ?\Udibo\OAuth2\Store\ReplayStoreInterface $replay): LogoutTokenSubject
    {
        $claims = $this->verified($token, $jwksUri, $algorithms, true);
        $event = 'http://schemas.openid.net/event/backchannel-logout';
        if (!($claims->events ?? null) instanceof \stdClass || !($claims->events->$event ?? null) instanceof \stdClass
            || property_exists($claims, 'nonce') || !is_string($claims->jti ?? null) || $claims->jti === '' || !is_int($claims->exp ?? null)
            || (property_exists($claims, 'sub') && !is_string($claims->sub))
            || (property_exists($claims, 'sid') && !is_string($claims->sid))) {
            throw new \UnexpectedValueException('Malformed logout claims');
        }
        $subject = new LogoutTokenSubject(is_string($claims->sub ?? null) ? $claims->sub : null, is_string($claims->sid ?? null) ? new Secret($claims->sid) : null);
        if ($replay === null) {
            return $subject;
        }
        $key = hash('sha256', json_encode(['oidc-logout',$this->issuer,$this->clientId,$claims->jti], JSON_THROW_ON_ERROR));
        if ($claims->exp > intdiv(PHP_INT_MAX, 1000) - self::CLOCK_TOLERANCE_SECONDS || !$replay->spend($key, new \DateTimeImmutable('@' . ($claims->exp + self::CLOCK_TOLERANCE_SECONDS)))) {
            throw new \UnexpectedValueException('Logout claim unavailable');
        }
        return $subject;
    }

    /** @param list<string>|null $algorithms */
    private function verified(#[\SensitiveParameter] Secret $token, string $jwksUri, ?array $algorithms, bool $logout): \stdClass
    {
        $types = $logout ? ['jwt','application/jwt','logout+jwt','application/logout+jwt'] : ['jwt','application/jwt'];
        $segments = explode('.', $token->expose(), 4);
        if (count($segments) !== 3 || $segments[2] === '') {
            throw new \UnexpectedValueException('Expected a signed ID token');
        }
        $header = json_decode(Jwk::decode($segments[0]), depth: 32, flags: JSON_THROW_ON_ERROR);
        if (!$header instanceof \stdClass || !is_string($header->alg ?? null)
            || !in_array($header->alg, ['RS256','ES256'], true)
            || ($algorithms !== null && !in_array($header->alg, $algorithms, true))
            || (property_exists($header, 'typ') && (!is_string($header->typ) || !in_array(strtolower($header->typ), $types, true)))
            || (property_exists($header, 'kid') && !is_string($header->kid))) {
            throw new \UnexpectedValueException('Unsupported ID token header');
        }
        $slot = hash('sha256', json_encode(['id-key-v1',$this->issuer,$jwksUri,$header->alg,$header->kid ?? null], JSON_THROW_ON_ERROR));
        $cached = $this->cache?->get($slot);
        if (is_string($cached)) {
            $entry = json_decode($cached, depth: 32, flags: JSON_THROW_ON_ERROR);
            if ($entry instanceof \stdClass && is_int($entry->until ?? null) && $entry->until > $this->clock->now()->getTimestamp()) {
                $claims = $this->check($token, $header, [$entry->key ?? null], $logout, null);
                if ($claims !== null) {
                    return $claims;
                }
            }
        }
        $jwks = $this->http->json($this->http->request('GET', $jwksUri));
        if (!is_array($jwks->keys ?? null) || count($jwks->keys) > 128) {
            throw new \UnexpectedValueException('Invalid issuer key set');
        }
        return $this->check($token, $header, $jwks->keys, $logout, $slot) ?? throw new \UnexpectedValueException('Unverified ID token');
    }

    /** @param array<array-key,mixed> $keys */
    private function check(#[\SensitiveParameter] Secret $token, \stdClass $header, array $keys, bool $logout, ?string $slot): ?\stdClass
    {
        $instant = $this->clock->now();
        $verificationClock = new class ($instant->modify('-' . self::CLOCK_TOLERANCE_SECONDS . ' seconds')) implements ClockInterface {
            public function __construct(private readonly \DateTimeImmutable $now) {}
            public function now(): \DateTimeImmutable
            {
                return $this->now;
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
                $this->validate($claims, $logout, $instant->getTimestamp());
                if ($slot !== null && $this->cache !== null) {
                    $public = array_intersect_key((array) $jwk, array_flip(['kty','kid','alg','use','key_ops','crv','x','y','n','e']));
                    $this->cache->set($slot, json_encode(['until' => $instant->getTimestamp() + 300,'key' => $public], JSON_THROW_ON_ERROR), 300);
                }
                return $claims;
            }
        }
        return null;
    }

    private function validate(#[\SensitiveParameter] \stdClass $claims, bool $logout, int $now): void
    {
        $aud = is_array($claims->aud ?? null) ? $claims->aud : [$claims->aud ?? null];
        if (($claims->iss ?? null) !== $this->issuer
            || !in_array($this->clientId, $aud, true) || count(array_filter($aud, 'is_string')) !== count($aud)
            || (!$logout && (count($aud) > 1 || property_exists($claims, 'azp')) && ($claims->azp ?? null) !== $this->clientId)
            || !is_int($claims->iat ?? null) || $claims->iat > $now + self::CLOCK_TOLERANCE_SECONDS
            || (property_exists($claims, 'nbf') && (!is_int($claims->nbf) || $claims->nbf > $now + self::CLOCK_TOLERANCE_SECONDS))
            || Expiry::jwt($claims->exp ?? null, $now, skewSeconds: self::CLOCK_TOLERANCE_SECONDS)) {
            throw new \UnexpectedValueException('ID token claim mismatch');
        }
    }
}
