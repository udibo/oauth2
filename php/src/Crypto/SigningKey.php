<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Brick\Math\BigInteger;
use Udibo\OAuth2\Secret;

/** OpenSSL private JWK for RS256, ES256 or RFC 9964 ML-DSA signatures. */
final readonly class SigningKey
{
    private \OpenSSLAsymmetricKey $private;
    private string $algorithm;
    private string $kid;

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
            $der = Der::mlDsa($alg, Jwk::decode($jwk->priv ?? null), true);
            $private = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n");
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
