<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Crypto\{Der, Jwk};
use Udibo\OAuth2\Secret;

/** Sign RFC 9449 proofs with a dedicated P-256 client key. */
final class DpopProof
{
    /** Generate a P-256 key for one sender. Keep the key for the entire lifetime of bound tokens. */
    public static function generateKey(): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        return $key !== false ? $key : throw new \RuntimeException('Could not generate a DPoP key');
    }

    /** @var array<string,string> */
    private array $nonces = [];
    private readonly \Random\Randomizer $random;
    private readonly \stdClass $public;

    /** Keep the same private key for the entire lifetime of its bound tokens. */
    public function __construct(#[\SensitiveParameter] private readonly \OpenSSLAsymmetricKey $key, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        $this->random = new \Random\Randomizer($engine);
        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || !is_array($details['ec'] ?? null) || ($details['ec']['curve_name'] ?? null) !== 'prime256v1'
            || !is_string($details['ec']['d'] ?? null) || !is_string($details['ec']['x'] ?? null) || !is_string($details['ec']['y'] ?? null)) {
            throw new \InvalidArgumentException('DPoP requires a P-256 private key');
        }
        $this->public = (object) ['kty' => 'EC','crv' => 'P-256',
            'x' => Jwk::encode(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)),
            'y' => Jwk::encode(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT))];
    }

    private static function origin(string $url): string
    {
        $parts = parse_url(ClientHttp::endpoint($url));
        if (!isset($parts['scheme'],$parts['host'])) {
            throw new \InvalidArgumentException('Missing proof origin');
        }
        return $parts['scheme'] . '://' . strtolower($parts['host']) . (isset($parts['port']) ? ':' . $parts['port'] : '');
    }

    /** Record a server nonce for that origin only. */
    public function remember(string $url, string $nonce): void
    {
        if ($nonce !== '' && strlen($nonce) <= 4096) {
            $origin = self::origin($url);
            unset($this->nonces[$origin]);
            $this->nonces[$origin] = $nonce;
            if (count($this->nonces) > 100) {
                array_shift($this->nonces);
            }
        }
    }

    /** Create a single-use proof, binding the access token on protected requests. */
    public function sign(string $method, string $url, ClockInterface $clock, #[\SensitiveParameter] ?Secret $accessToken = null): Secret
    {
        $header = ['typ' => 'dpop+jwt','alg' => 'ES256','jwk' => $this->public];
        $origin = self::origin($url);
        $claims = ['htu' => explode('?', $url, 2)[0], 'htm' => strtoupper($method), 'iat' => $clock->now()->getTimestamp(), 'jti' => Jwk::encode($this->random->getBytes(32))];
        if (isset($this->nonces[$origin])) {
            $claims['nonce'] = $this->nonces[$origin];
        }
        if ($accessToken !== null) {
            $claims['ath'] = Jwk::encode(hash('sha256', $accessToken->expose(), true));
        }
        $input = Jwk::encode(json_encode($header, JSON_THROW_ON_ERROR)) . '.' . Jwk::encode(json_encode($claims, JSON_THROW_ON_ERROR));
        if (!openssl_sign($input, $der, $this->key, 'sha256') || !is_string($der)) {
            throw new \RuntimeException('DPoP signing failed');
        }
        return new Secret($input . '.' . Jwk::encode(Der::rawSignature($der)));
    }
}
