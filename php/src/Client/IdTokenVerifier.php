<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{Expiry, Secret};
use Udibo\OAuth2\Crypto\{Jwk, VerificationKey};

/** @internal Validate an ID token using only the configured issuer's public key set. */
final readonly class IdTokenVerifier
{
    public const ISSUER_MISMATCH = 'ID token issuer does not match the configured issuer';
    public const NOT_YET_VALID = 'ID token is not valid yet. Check the client and provider clocks.';
    private const MAX_SID_UNITS = 512;
    private const CLOCK_TOLERANCE_SECONDS = 120;
    private const KEY_SET_TTL_SECONDS = 3600;
    private const REFETCH_INTERVAL_SECONDS = 30;

    /** @param list<string> $allowed */
    public function __construct(private ClientHttp $http, private ClockInterface $clock, private string $issuer, private string $clientId, private ?\Psr\SimpleCache\CacheInterface $cache = null, private array $allowed = ['RS256','ES256'], private IdTokenKeyMemo $memo = new IdTokenKeyMemo()) {}

    /**
     * @param array<array-key,string> $values
     * @return non-empty-list<string>
     */
    public static function algorithms(array $values): array
    {
        if ($values === [] || !array_is_list($values)) {
            throw new \InvalidArgumentException('Expected a nonempty list of ID token algorithms');
        }
        $copy = [];
        foreach ($values as $value) {
            if (!in_array($value, ['RS256','RS384','RS512','ES256','ES384','ES512','PS256','PS384','PS512','ML-DSA-44','ML-DSA-65','ML-DSA-87'], true)) {
                throw new \InvalidArgumentException('Unsupported ID token algorithm');
            }
            if (str_starts_with($value, 'ML-DSA-') && (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000)) {
                throw new \InvalidArgumentException('ML-DSA requires PHP 8.4 and OpenSSL 3.5 or newer');
            }
            $copy[] = $value;
        }
        return $copy;
    }

    /** Check a verified token's auth_time against a pending login's age limit. */
    public static function ageError(mixed $auth, int $limit, int $now): ?string
    {
        if ((!is_int($auth) && !is_float($auth)) || !is_finite($auth)) {
            return 'the ID token has no valid auth_time';
        }
        $age = $now - $auth;
        return $age < -60 || $age > ($limit === 0 ? 600 : $limit) + 60
            ? 'the ID token does not satisfy the requested authentication age' : null;
    }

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
            || !in_array($header->alg, $this->allowed, true)
            || ($algorithms !== null && !in_array($header->alg, $algorithms, true))
            || (property_exists($header, 'typ') && (!is_string($header->typ) || !in_array(strtolower($header->typ), $types, true)))
            || (property_exists($header, 'kid') && !is_string($header->kid))) {
            throw new \UnexpectedValueException('Unsupported ID token header');
        }
        $slot = hash('sha256', json_encode(['id-keys-v2',$this->issuer,$jwksUri], JSON_THROW_ON_ERROR));
        $now = $this->clock->now()->getTimestamp();
        $saved = $this->load($slot);
        $keys = [];
        $fetched = 0;
        if ($saved !== null) {
            if ($saved['fetched'] <= $now && $now - $saved['fetched'] < self::KEY_SET_TTL_SECONDS) {
                $keys = $saved['keys'];
                $fetched = $saved['fetched'];
                $claims = $this->check($token, $header, $keys, $logout);
                if ($claims !== null) {
                    return $claims;
                }
            }
            if ($saved['attempt'] <= $now && $now - $saved['attempt'] < self::REFETCH_INTERVAL_SECONDS) {
                throw new \UnexpectedValueException('Unverified ID token');
            }
        }
        $this->save($slot, $fetched, $now, $keys);
        $jwks = $this->http->json($this->http->request('GET', $jwksUri));
        if (!is_array($jwks->keys ?? null) || count($jwks->keys) > 128) {
            throw new \UnexpectedValueException('Invalid issuer key set');
        }
        $keys = self::publicKeys($jwks->keys);
        $completed = $this->clock->now()->getTimestamp();
        $this->save($slot, $completed, $completed, $keys);
        return $this->check($token, $header, $keys, $logout) ?? throw new \UnexpectedValueException('Unverified ID token');
    }

    /** @return null|array{fetched:int,attempt:int,keys:list<\stdClass>} */
    private function load(string $slot): ?array
    {
        $saved = $this->cache !== null ? $this->cache->get($slot) : $this->memo->get($slot);
        if (!is_string($saved)) {
            return null;
        }
        $doc = json_decode($saved, depth: 32, flags: JSON_THROW_ON_ERROR);
        if (!$doc instanceof \stdClass || !is_int($doc->fetched ?? null) || !is_int($doc->attempt ?? null) || !is_array($doc->keys ?? null)) {
            return null;
        }
        return ['fetched' => $doc->fetched,'attempt' => $doc->attempt,'keys' => self::publicKeys($doc->keys)];
    }

    /** @param list<\stdClass> $keys */
    private function save(string $slot, int $fetched, int $attempt, array $keys): void
    {
        $snapshot = json_encode(['fetched' => $fetched,'attempt' => $attempt,'keys' => $keys], JSON_THROW_ON_ERROR);
        if ($this->cache !== null) {
            $this->cache->set($slot, $snapshot, self::KEY_SET_TTL_SECONDS);
            return;
        }
        $this->memo->set($slot, $snapshot);
    }

    /**
     * @param array<array-key,mixed> $keys
     * @return list<\stdClass>
     */
    private static function publicKeys(array $keys): array
    {
        $public = [];
        foreach (array_slice($keys, 0, 128) as $jwk) {
            if (!$jwk instanceof \stdClass || array_intersect(['k','d','priv','p','q','dp','dq','qi','oth'], array_keys((array) $jwk)) !== []) {
                continue;
            }
            $public[] = (object) array_intersect_key((array) $jwk, array_flip(['kty','kid','alg','use','key_ops','crv','x','y','n','e','pub']));
        }
        return $public;
    }

    /** @param array<array-key,mixed> $keys */
    private function check(#[\SensitiveParameter] Secret $token, \stdClass $header, array $keys, bool $logout): ?\stdClass
    {
        $instant = $this->clock->now();
        $verificationClock = new class ($instant->modify('-' . self::CLOCK_TOLERANCE_SECONDS . ' seconds')) implements ClockInterface {
            public function __construct(private \DateTimeImmutable $now) {}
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
                return $claims;
            }
        }
        return null;
    }

    private function validate(#[\SensitiveParameter] \stdClass $claims, bool $logout, int $now): void
    {
        $aud = is_array($claims->aud ?? null) ? $claims->aud : [$claims->aud ?? null];
        if (($claims->iss ?? null) !== $this->issuer) {
            throw new \UnexpectedValueException(self::ISSUER_MISMATCH);
        }
        $latest = $now + self::CLOCK_TOLERANCE_SECONDS;
        if ((is_int($claims->iat ?? null) && $claims->iat > $latest)
            || (is_int($claims->nbf ?? null) && $claims->nbf > $latest)) {
            throw new \UnexpectedValueException(self::NOT_YET_VALID);
        }
        if (!in_array($this->clientId, $aud, true) || count(array_filter($aud, 'is_string')) !== count($aud)
            || (!$logout && (count($aud) > 1 || property_exists($claims, 'azp')) && ($claims->azp ?? null) !== $this->clientId)
            || !is_int($claims->iat ?? null)
            || (property_exists($claims, 'nbf') && !is_int($claims->nbf))
            || Expiry::jwt($claims->exp ?? null, $now, skewSeconds: self::CLOCK_TOLERANCE_SECONDS)) {
            throw new \UnexpectedValueException('ID token claim mismatch');
        }
    }
}
