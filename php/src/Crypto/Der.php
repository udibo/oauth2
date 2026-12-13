<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

/** @internal Minimal definite-length encodings for OpenSSL keys and ECDSA signatures. */
final class Der
{
    private static function field(int $tag, #[\SensitiveParameter] string $body): string
    {
        $n = strlen($body);
        return chr($tag) . ($n < 128 ? chr($n) : ($n < 256 ? "\x81" . chr($n) : "\x82" . pack('n', $n))) . $body;
    }

    private static function integer(string $value): string
    {
        $value = ltrim($value, "\0");
        return self::field(2, ($value === '' || ord($value[0]) >= 128 ? "\0" : '') . $value);
    }

    public static function rsa(string $modulus, string $exponent): string
    {
        $rsa = self::field(48, self::integer($modulus) . self::integer($exponent));
        return self::field(48, hex2bin('300d06092a864886f70d0101010500') . self::field(3, "\0" . $rsa));
    }

    public static function ec(string $curve, string $x, string $y): string
    {
        $identifier = match ($curve) {
            'P-256' => '301306072a8648ce3d020106082a8648ce3d030107',
            'P-384' => '301006072a8648ce3d020106052b81040022',
            'P-521' => '301006072a8648ce3d020106052b81040023',
            default => throw new \InvalidArgumentException('Unsupported curve'),
        };
        return self::field(48, hex2bin($identifier) . self::field(3, "\0\x04" . $x . $y));
    }

    public static function mlDsa(string $algorithm, #[\SensitiveParameter] string $bytes, bool $private): string
    {
        [$oid, $width] = match ($algorithm) {
            'ML-DSA-44' => [17, 1312],
            'ML-DSA-65' => [18, 1952],
            'ML-DSA-87' => [19, 2592],
            default => throw new \InvalidArgumentException('Unknown ML-DSA algorithm'),
        };
        if (strlen($bytes) !== ($private ? 32 : $width)) {
            throw new \InvalidArgumentException('Incorrect ML-DSA key size');
        }
        $id = hex2bin('300b06096086480165030403') . chr($oid);
        return $private
            ? self::field(48, "\x02\x01\x00" . $id . self::field(4, self::field(128, $bytes)))
            : self::field(48, $id . self::field(3, "\0" . $bytes));
    }

    public static function mlDsaPrivate(string $alg, #[\SensitiveParameter] string $seed): \OpenSSLAsymmetricKey|false
    {
        $der = self::mlDsa($alg, $seed, true);
        return openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n");
    }

    public static function mlDsaPublicBytes(string $algorithm, mixed $pem): string
    {
        if (!is_string($pem)) {
            throw new \RuntimeException('Missing OpenSSL public key');
        }
        $public = base64_decode(str_replace(['-----BEGIN PUBLIC KEY-----','-----END PUBLIC KEY-----'], '', $pem), true);
        $width = match ($algorithm) {
            'ML-DSA-44' => 1312,'ML-DSA-65' => 1952,'ML-DSA-87' => 2592,
            default => throw new \InvalidArgumentException('Unknown ML-DSA algorithm'),
        };
        if ($public === false || strlen($public) < $width || self::mlDsa($algorithm, substr($public, -$width), false) !== $public) {
            throw new \RuntimeException('Invalid ML-DSA public key');
        }
        return substr($public, -$width);
    }

    public static function signature(string $raw, int $width): string
    {
        if (strlen($raw) !== 2 * $width) {
            throw new \InvalidArgumentException('Invalid JOSE signature width');
        }
        return self::field(48, self::integer(substr($raw, 0, $width)) . self::integer(substr($raw, $width)));
    }

    /** Only OpenSSL's own P-256 signing output enters this decoder. */
    public static function rawSignature(string $der): string
    {
        $offset = 2;
        $raw = '';
        for ($i = 0; $i < 2; ++$i) {
            $length = ord($der[$offset + 1]);
            $offset += 2;
            $raw .= str_pad(ltrim(substr($der, $offset, $length), "\0"), 32, "\0", STR_PAD_LEFT);
            $offset += $length;
        }
        if (self::signature($raw, 32) !== $der) {
            throw new \RuntimeException('Unexpected OpenSSL signature');
        }
        return $raw;
    }
}
