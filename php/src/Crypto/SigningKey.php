<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Brick\Math\BigInteger;
use Udibo\OAuth2\{Secret,SigningAlgorithm};

/** OpenSSL private JWK for RS256, ES256 or RFC 9964 ML-DSA signatures. */
final readonly class SigningKey
{
    private \OpenSSLAsymmetricKey $private;
    /** Pinned JOSE algorithm. */
    public string $algorithm;
    /** Identifier sent in signed token headers. */
    public string $kid;
    private \stdClass $public;
    private Secret $document;

    /** Import an extractable signing key. Reject public/private mismatches before use. */
    public function __construct(#[\SensitiveParameter] \stdClass $jwk)
    {
        $alg = property_exists($jwk, 'alg') ? $jwk->alg : (($jwk->kty ?? null) === 'RSA' ? 'RS256' : 'ES256');
        if (!in_array($alg, ['ES256', 'RS256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'], true) || ($jwk->ext ?? true) !== true
            || (property_exists($jwk, 'key_ops') && (!is_array($jwk->key_ops) || !in_array('sign', $jwk->key_ops, true)))) {
            throw new \InvalidArgumentException('Unsupported signing key');
        }
        $this->algorithm = $alg;
        $kid = $jwk->kid ?? Jwk::thumbprint($jwk);
        if (!is_string($kid) || $kid === '') {
            throw new \InvalidArgumentException('Invalid key identifier');
        }
        $this->kid = $kid;
        $public = clone $jwk;
        unset($public->priv, $public->d, $public->p, $public->q, $public->dp, $public->dq, $public->qi, $public->key_ops);
        $verifier = new VerificationKey($public, $alg);
        if (str_starts_with($alg, 'ML-DSA-')) {
            $private = Der::mlDsaPrivate($alg, Jwk::decode($jwk->priv ?? null));
        } else {
            $fields = $alg === 'ES256' ? ['x', 'y', 'd'] : ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'];
            $params = [];
            foreach ($fields as $field) {
                $name = match ($field) {
                    'dp' => 'dmp1',
                    'dq' => 'dmq1',
                    'qi' => 'iqmp',
                    default => $field,
                };
                $params[$name] = Jwk::decode($jwk->{$field} ?? null);
                if ($alg === 'RS256' && $field !== 'n' && $field !== 'e'
                    && ($params[$name][0] === "\0" || strlen($params[$name]) < 64 || strlen($params[$name]) > strlen($params['n'] ?? ''))) {
                    throw new \InvalidArgumentException('Invalid RSA private integer');
                }
            }
            if ($alg === 'ES256') {
                if (strlen($params['d']) !== 32) {
                    throw new \InvalidArgumentException('Invalid P-256 signing key');
                }
                $params['curve_name'] = 'prime256v1';
            } else {
                self::checkRsa($params);
            }
            $private = openssl_pkey_new([($alg === 'ES256' ? 'ec' : 'rsa') => $params]);
        }
        if ($private === false) {
            throw new \InvalidArgumentException('Invalid signing key');
        }
        $this->private = $private;
        $canonical = ['kid' => $kid,'alg' => $alg,'use' => 'sig'];
        foreach (['kty','crv','x','y','d','n','e','p','q','dp','dq','qi','pub','priv'] as $name) {
            if (is_string($jwk->$name ?? null)) {
                $canonical[$name] = $jwk->$name;
            }
        }
        $this->public = (object) array_intersect_key($canonical, array_flip(['kid','alg','use','kty','crv','x','y','n','e','pub']));
        $this->document = new Secret(json_encode($canonical, JSON_THROW_ON_ERROR));
        $probe = $this->sign((object) ['test' => true]);
        if (!$verifier->acceptsProbe($probe)) {
            throw new \InvalidArgumentException('Mismatched key pair');
        }
    }

    /**
     * OpenSSL can fall back to the private exponent when CRT data is wrong.
     * Validate all supplied integers once at import, before any signing operation.
     * @param array<string,string> $params
     */
    private static function checkRsa(#[\SensitiveParameter] array $params): void
    {
        $values = array_map(static fn(#[\SensitiveParameter] string $bytes) => BigInteger::fromBytes($bytes, false), $params);
        $p = $values['p'];
        $q = $values['q'];
        $d = $values['d'];
        $ed = $d->multipliedBy($values['e']);
        if (!$p->multipliedBy($q)->isEqualTo($values['n'])
            || !$d->isLessThan($values['n'])
            || !$ed->mod($p->minus(1))->isEqualTo(1)
            || !$ed->mod($q->minus(1))->isEqualTo(1)
            || !$d->mod($p->minus(1))->isEqualTo($values['dmp1'])
            || !$d->mod($q->minus(1))->isEqualTo($values['dmq1'])
            || !$values['iqmp']->isLessThan($p)
            || !$values['iqmp']->multipliedBy($q)->mod($p)->isEqualTo(1)) {
            throw new \InvalidArgumentException('Inconsistent RSA parameters');
        }
    }

    /** Generate an extractable issuer key using the linked OpenSSL provider. */
    public static function generate(SigningAlgorithm $algorithm = SigningAlgorithm::ES256, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): self
    {
        $random = new \Random\Randomizer($engine);
        $alg = $algorithm->value;
        if ($algorithm === SigningAlgorithm::ES256 || $algorithm === SigningAlgorithm::RS256) {
            $ec = $algorithm === SigningAlgorithm::ES256;
            $key = openssl_pkey_new($ec ? ['private_key_type' => OPENSSL_KEYTYPE_EC,'curve_name' => 'prime256v1'] : ['private_key_type' => OPENSSL_KEYTYPE_RSA,'private_key_bits' => 2048]);
            $details = $key === false ? false : openssl_pkey_get_details($key);
            $fields = $details[$ec ? 'ec' : 'rsa'] ?? null;
            if (!is_array($fields)) {
                throw new \RuntimeException('OpenSSL could not generate a signing key');
            }
            $jwk = $ec ? (object) ['kty' => 'EC','crv' => 'P-256'] : (object) ['kty' => 'RSA'];
            foreach ($ec ? ['x','y','d'] : ['n','e','d','p','q','dmp1','dmq1','iqmp'] as $field) {
                $bytes = $fields[$field] ?? null;
                if (!is_string($bytes)) {
                    throw new \RuntimeException('Missing private key component');
                }
                $name = match ($field) {
                    'dmp1' => 'dp','dmq1' => 'dq','iqmp' => 'qi',default => $field,
                };
                $jwk->$name = Jwk::encode($ec ? str_pad($bytes, 32, "\0", STR_PAD_LEFT) : $bytes);
            }
        } else {
            if (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000) {
                throw new \InvalidArgumentException('ML-DSA requires PHP 8.4 and OpenSSL 3.5');
            }
            $seed = $random->getBytes(32);
            $key = Der::mlDsaPrivate($alg, $seed);
            $pem = $key === false ? null : (openssl_pkey_get_details($key)['key'] ?? null);
            $jwk = (object) ['kty' => 'AKP','priv' => Jwk::encode($seed),'pub' => Jwk::encode(Der::mlDsaPublicBytes($alg, $pem))];
        }
        $jwk->kid = \Udibo\OAuth2\Store\OpaqueCredential::generate($random)->expose();
        $jwk->alg = $alg;
        $jwk->use = 'sig';
        return new self($jwk);
    }

    /** Public verification material suitable for publication in a JWKS. */
    public function publicJwk(): \stdClass
    {
        return clone $this->public;
    }

    /** Return a private JWK as sensitive JSON. Reveal only when writing to trusted storage. */
    public function export(): Secret
    {
        return $this->document;
    }

    /** Sign application claims with a controlled type, key identifier and algorithm. */
    public function sign(#[\SensitiveParameter] \stdClass $claims, string $type = 'JWT'): Secret
    {
        $header = ['alg' => $this->algorithm, 'typ' => $type, 'kid' => $this->kid];
        $flags = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
        $input = Jwk::encode(json_encode($header, $flags)) . '.' . Jwk::encode(json_encode($claims, $flags));
        if (!openssl_sign($input, $signature, $this->private, str_starts_with($this->algorithm, 'ML-DSA-') ? 0 : 'sha256') || !is_string($signature)) {
            throw new \RuntimeException('Signing failed');
        }
        $raw = $this->algorithm === 'ES256' ? Der::rawSignature($signature) : $signature;
        return new Secret($input . '.' . Jwk::encode($raw));
    }
}
