<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Secret;

/** @internal An issuer's published keys. */
final class VerificationKeys
{
    private const PRIVATE_MEMBERS = ['k', 'd', 'priv', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];
    private const PUBLIC_MEMBERS = ['kty', 'kid', 'alg', 'use', 'key_ops', 'crv', 'x', 'y', 'n', 'e'];

    /**
     * The keys with only public members kept. A key carrying private material is left out.
     *
     * @param array<array-key,mixed> $keys
     * @return list<\stdClass>
     */
    public static function publicOnly(#[\SensitiveParameter] array $keys, string $extraMember): array
    {
        $kept = array_flip([...self::PUBLIC_MEMBERS, $extraMember]);
        $public = [];
        foreach ($keys as $jwk) {
            if ($jwk instanceof \stdClass && array_intersect(self::PRIVATE_MEMBERS, array_keys((array) $jwk)) === []) {
                $public[] = (object) array_intersect_key((array) $jwk, $kept);
            }
        }
        return $public;
    }

    /**
     * Expiry is judged `$toleranceSeconds` before `$now`.
     *
     * @param array<array-key,mixed> $keys
     * @return array{\stdClass,\stdClass}|null The claims and the key that verified them.
     */
    public static function verify(array $keys, ?string $kid, string $algorithm, #[\SensitiveParameter] Secret $jwt, \DateTimeImmutable $now, int $toleranceSeconds): ?array
    {
        $clock = new class ($now->modify("-$toleranceSeconds seconds")) implements ClockInterface {
            public function __construct(private readonly \DateTimeImmutable $time) {}
            public function now(): \DateTimeImmutable
            {
                return $this->time;
            }
        };
        foreach ($keys as $jwk) {
            if (!$jwk instanceof \stdClass || ($kid !== null && ($jwk->kid ?? null) !== $kid)) {
                continue;
            }
            try {
                $key = new VerificationKey($jwk, $algorithm);
            } catch (\InvalidArgumentException) {
                continue;
            }
            $claims = $key->verify($jwt, $clock);
            if ($claims !== null) {
                return [$claims, $jwk];
            }
        }
        return null;
    }
}
