<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Crypto\Der;

/** @internal Import only the public component of a supported COSE signature key. */
final readonly class CoseKey
{
    public function __construct(public PasskeyAlgorithm $algorithm, private string|\OpenSSLAsymmetricKey $key) {}
    public static function read(string $bytes): self
    {
        $reader = new CborReader($bytes);
        $key = $reader->item();
        $reader->finish();
        $id = $key->get(3)->value;
        $alg = is_int($id) ? PasskeyAlgorithm::tryFrom($id) : null;
        $kty = $key->get(1)->value;
        $param = $key->get(-1);
        if ($alg === PasskeyAlgorithm::EdDSA && $kty === 1 && $param->value === 6) {
            $x = $key->get(-2)->bytes();
            if (strlen($x) !== 32) {
                throw new \InvalidArgumentException('Invalid Ed25519 public key');
            }
            return new self($alg, $x);
        }
        if ($alg === PasskeyAlgorithm::ES256 && $kty === 2 && $param->value === 1) {
            $x = $key->get(-2)->bytes();
            $y = $key->get(-3)->bytes();
            if (strlen($x) !== 32 || strlen($y) !== 32) {
                throw new \InvalidArgumentException('Invalid P-256 key');
            }
            $der = Der::ec('P-256', $x, $y);
        } elseif ($alg === PasskeyAlgorithm::RS256 && $kty === 3) {
            $n = ltrim($param->bytes(), "\0");
            $e = ltrim($key->get(-2)->bytes(), "\0");
            if (strlen($n) < 256 || strlen($n) > 1024 || (strlen($n) === 256 && ord($n[0]) < 128) || $e === '' || $e === "\1" || (ord($e[-1]) & 1) === 0 || strlen($e) > strlen($n) || (strlen($e) === strlen($n) && strcmp($e, $n) >= 0)) {
                throw new \InvalidArgumentException('Invalid RSA key');
            }
            $der = Der::rsa($n, $e);
        } elseif ($alg !== null && $kty === 7 && PHP_VERSION_ID >= 80400 && OPENSSL_VERSION_NUMBER >= 0x30500000) {
            $der = Der::mlDsa($alg->algorithm(), $param->bytes(), false);
        } else {
            throw new \InvalidArgumentException('Invalid COSE key');
        }
        $public = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n");
        if ($public === false) {
            throw new \InvalidArgumentException('Invalid public key');
        }
        return new self($alg, $public);
    }
    public function verify(string $message, string $signature): bool
    {
        if (is_string($this->key)) {
            return $this->key !== '' && strlen($signature) === 64 && sodium_crypto_sign_verify_detached($signature, $message, $this->key);
        }
        // OpenSSL requires canonical DER and consumes the complete ECDSA signature.
        return openssl_verify($message, $signature, $this->key, match ($this->algorithm) {
            PasskeyAlgorithm::ES256,PasskeyAlgorithm::RS256 => 'sha256',default => 0,
        }) === 1;
    }
}
