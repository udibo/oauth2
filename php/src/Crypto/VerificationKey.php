<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Absent;
use Udibo\OAuth2\Expiry;
use Udibo\OAuth2\Secret;

/** A verification key pinned to a single trusted JWS algorithm. */
final readonly class VerificationKey
{
    private \OpenSSLAsymmetricKey $public;
    private string|int $digest;
    private int $width;

    /** Import a public signature key and refuse incompatible algorithms at construction. */
    public function __construct(#[\SensitiveParameter] \stdClass $jwk, private string $algorithm)
    {
        if (array_intersect(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'priv'], array_keys((array) $jwk)) !== []
            || (property_exists($jwk, 'alg') && $jwk->alg !== $algorithm)
            || (property_exists($jwk, 'use') && $jwk->use !== 'sig')
            || (property_exists($jwk, 'key_ops') && (!is_array($jwk->key_ops) || !in_array('verify', $jwk->key_ops, true)))) {
            throw new \InvalidArgumentException('Expected a public verification key');
        }
        [$this->digest, $this->width, $curve] = match ($algorithm) {
            'RS256', 'PS256' => ['sha256', 0, ''],
            'RS384', 'PS384' => ['sha384', 0, ''],
            'RS512', 'PS512' => ['sha512', 0, ''],
            'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87' => [0, 0, ''],
            'ES256' => ['sha256', 32, 'P-256'],
            'ES384' => ['sha384', 48, 'P-384'],
            'ES512' => ['sha512', 66, 'P-521'],
            default => throw new \InvalidArgumentException('Unsupported JWS algorithm'),
        };
        if ($this->digest === 0) {
            if (($jwk->kty ?? null) !== 'AKP' || ($jwk->alg ?? null) !== $algorithm || PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000) {
                throw new \InvalidArgumentException('ML-DSA requires an AKP key and PHP 8.4 with OpenSSL 3.5 or newer');
            }
            $der = Der::mlDsa($algorithm, Jwk::decode($jwk->pub ?? null), false);
        } elseif ($this->width === 0 && ($jwk->kty ?? null) === 'RSA') {
            $n = Jwk::decode($jwk->n ?? null);
            $e = Jwk::decode($jwk->e ?? null);
            if (strlen($n) < 256 || strlen($n) > 1024 || $n[0] === "\0" || strlen($e) > 4 || $e[0] === "\0"
                || (ord($e[-1]) & 1) === 0 || $e === "\1" || (ord($n[-1]) & 1) === 0) {
                throw new \InvalidArgumentException('Invalid RSA public key');
            }
            $der = Der::rsa($n, $e);
        } elseif ($this->width > 0 && ($jwk->kty ?? null) === 'EC' && ($jwk->crv ?? null) === $curve) {
            $x = Jwk::decode($jwk->x ?? null);
            $y = Jwk::decode($jwk->y ?? null);
            if (strlen($x) !== $this->width || strlen($y) !== $this->width) {
                throw new \InvalidArgumentException('Invalid EC coordinates');
            }
            $der = Der::ec($curve, $x, $y);
        } else {
            throw new \InvalidArgumentException('JWK incompatible with configured algorithm');
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $public = openssl_pkey_get_public($pem);
        if ($public === false || ($this->digest !== 0 && $this->width === 0 && (openssl_pkey_get_details($public)['bits'] ?? 0) < 2048)) {
            throw new \InvalidArgumentException('Invalid public key');
        }
        $this->public = $public;
    }

    /** @internal Check signing-key consistency without consulting a clock. */
    public function acceptsProbe(#[\SensitiveParameter] Secret $jwt): bool
    {
        $result = $this->verified($jwt, 0);
        return $result !== null && (array) $result[1] === ['test' => true];
    }

    /** Verify the compact signature and any expiry. Applications must still validate the intended profile. */
    public function verify(#[\SensitiveParameter] Secret $jwt, ClockInterface $clock): ?\stdClass
    {
        return $this->verified($jwt, $clock->now()->getTimestamp())[1] ?? null;
    }

    /** Verify an RFC 9068 access token for the specified issuer and audience using the supplied exp and nbf tolerance. */
    public function accessToken(#[\SensitiveParameter] Secret $jwt, ClockInterface $clock, string $issuer, string $audience, int $clockSkewSeconds = 0): ?\stdClass
    {
        $now = $clock->now()->getTimestamp();
        if ($clockSkewSeconds < 0) {
            throw new \InvalidArgumentException('Negative JWT clock skew');
        }
        $result = $this->verified($jwt, $now - $clockSkewSeconds);
        if ($result === null || $issuer === '' || $audience === '') {
            return null;
        }
        [$header, $claims] = $result;
        $aud = $claims->aud ?? null;
        $nbf = $claims->nbf ?? null;
        $iat = $claims->iat ?? null;
        if (!is_string($header->typ ?? null) || !in_array(strtolower($header->typ), ['at+jwt', 'application/at+jwt'], true)
            || (!is_int($iat) && !is_float($iat)) || !is_finite($iat) || ($claims->iss ?? null) !== $issuer
            || ($aud !== $audience && (!is_array($aud) || !in_array($audience, $aud, true)))
            || !isset($claims->exp)
            || (property_exists($claims, 'nbf') && ((!is_int($nbf) && !is_float($nbf)) || !is_finite($nbf) || $nbf > $now + $clockSkewSeconds))
            || array_intersect(['nonce', 'at_hash', 'c_hash', 's_hash'], array_keys((array) $claims)) !== []) {
            return null;
        }
        foreach (['sub', 'client_id', 'jti'] as $field) {
            if (!is_string($claims->{$field} ?? null) || $claims->{$field} === '') {
                return null;
            }
        }
        if (property_exists($claims, 'cnf') && (!$claims->cnf instanceof \stdClass || !is_string($claims->cnf->jkt ?? null) || $claims->cnf->jkt === '')) {
            return null;
        }
        $actor = $claims;
        $depth = 0;
        while (property_exists($actor, 'act')) {
            $actor = $actor->act;
            if (++$depth > 8 || !$actor instanceof \stdClass || !is_string($actor->sub ?? null) || $actor->sub === ''
                || !is_string($actor->client_id ?? null) || $actor->client_id === '') {
                return null;
            }
        }
        return $claims;
    }

    /** @return array{\stdClass,\stdClass}|null */
    private function verified(#[\SensitiveParameter] Secret $jwt, int $now): ?array
    {
        $parts = explode('.', $jwt->expose(), 4);
        if (count($parts) !== 3) {
            return null;
        }
        try {
            [$h, $p, $s] = $parts;
            $header = json_decode(Jwk::decode($h), false, 32, JSON_THROW_ON_ERROR);
            if (!$header instanceof \stdClass || ($header->alg ?? null) !== $this->algorithm || property_exists($header, 'crit') || property_exists($header, 'b64')) {
                return null;
            }
            $signature = Jwk::decode($s);
            if ($this->width !== 0) {
                $signature = Der::signature($signature, $this->width);
            }
            $valid = is_string($this->digest) && str_starts_with($this->algorithm, 'PS')
                ? Pss::verify($this->public, $this->digest, "$h.$p", $signature)
                : openssl_verify("$h.$p", $signature, $this->public, $this->digest) === 1;
            if (!$valid) {
                return null;
            }
            $claims = json_decode(Jwk::decode($p), false, 64, JSON_THROW_ON_ERROR);
            if (!$claims instanceof \stdClass) {
                return null;
            }
            $exp = property_exists($claims, 'exp') ? $claims->exp : Absent::Value;
            if (Expiry::jwt($exp, $now, required: false)) {
                return null;
            }
            return [$header, $claims];
        } catch (\InvalidArgumentException|\JsonException) {
            return null;
        }
    }
}
