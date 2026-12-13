<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{ErrorCode,OAuth2Error,Secret};
use Udibo\OAuth2\Crypto\{Jwk,VerificationKey};
use Udibo\OAuth2\Store\DpopReplayStoreInterface;

/** Verify and spend ES256 proof-of-possession JWTs against a trusted target URL. */
final readonly class DpopVerifier
{
    private const MAX_JTI_UNITS = 256;
    /** Use one shared replay store across every worker accepting the same proofs. */
    public function __construct(private ClockInterface $clock, private DpopReplayStoreInterface $replay, private int $maxAgeSeconds = 60, private int $maxFutureSeconds = 5)
    {
        if (min($maxAgeSeconds, $maxFutureSeconds) < 0 || max($maxAgeSeconds, $maxFutureSeconds) > 86400) {
            throw new \InvalidArgumentException('DPoP windows must be between zero and one day');
        }
    }

    /** Validate the proof and return its RFC 7638 thumbprint. Pass the token on protected requests. */
    public function verify(#[\SensitiveParameter] Secret $proof, string $method, string $target, #[\SensitiveParameter] ?Secret $accessToken = null): string
    {
        try {
            $header = json_decode(Jwk::decode(explode('.', $proof->expose(), 2)[0]), depth: 16, flags: JSON_THROW_ON_ERROR);
            if (!$header instanceof \stdClass || ($header->typ ?? null) !== 'dpop+jwt' || ($header->alg ?? null) !== 'ES256' || !($header->jwk ?? null) instanceof \stdClass) {
                throw new OAuth2Error(ErrorCode::InvalidDpopProof);
            }
            $key = new VerificationKey($header->jwk, 'ES256');
            $jkt = Jwk::thumbprint($header->jwk);
        } catch (\InvalidArgumentException|\JsonException) {
            throw new OAuth2Error(ErrorCode::InvalidDpopProof);
        }
        $claims = $key->verify($proof, $this->clock);
        $iat = $claims->iat ?? null;
        $now = (float) $this->clock->now()->format('U.v');
        if ($claims === null || (!is_float($iat) && !is_int($iat)) || !is_finite($iat) || $iat < $now - $this->maxAgeSeconds || $iat > $now + $this->maxFutureSeconds
            || !is_string($claims->jti ?? null) || $claims->jti === '' || strlen(mb_convert_encoding($claims->jti, 'UTF-16LE', 'UTF-8')) > 2 * self::MAX_JTI_UNITS
            || ($claims->htm ?? null) !== $method || !is_string($claims->htu ?? null) || self::uri($target) !== self::uri($claims->htu)
            || ($accessToken !== null && (!is_string($claims->ath ?? null) || !hash_equals(Jwk::encode(hash('sha256', $accessToken->expose(), true)), $claims->ath)))) {
            throw new OAuth2Error(ErrorCode::InvalidDpopProof);
        }
        $expiry = new \DateTimeImmutable('@' . ((int) ceil($iat) + $this->maxAgeSeconds + 60));
        if (!$this->replay->spend($jkt . ':' . $claims->jti, $expiry)) {
            throw new OAuth2Error(ErrorCode::InvalidDpopProof);
        }
        return $jkt;
    }

    private static function uri(string $url): string
    {
        $parts = parse_url($url);
        if (!isset($parts['scheme'],$parts['host']) || isset($parts['user']) || !in_array($parts['scheme'], ['https','http'], true)
            || preg_match('/[\x00-\x20\x7f\\\\]/D', $url) !== 0) {
            throw new OAuth2Error(ErrorCode::InvalidDpopProof);
        }
        $port = $parts['port'] ?? null;
        $default = $parts['scheme'] === 'https' ? 443 : 80;
        return $parts['scheme'] . '://' . strtolower($parts['host']) . ($port === null || $port === $default ? '' : ':' . $port) . ($parts['path'] ?? '/');
    }
}
