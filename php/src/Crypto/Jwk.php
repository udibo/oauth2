<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

/** Canonical key encodings shared by JWS and RFC 7638 thumbprints. */
final class Jwk
{
    /** Hash the required public members, ignoring private values and metadata. */
    public static function thumbprint(#[\SensitiveParameter] \stdClass $key): string
    {
        $names = match ($key->kty ?? null) {
            'RSA' => ['e', 'kty', 'n'],
            'EC' => ['crv', 'kty', 'x', 'y'],
            'OKP' => ['crv', 'kty', 'x'],
            'AKP' => ['alg', 'kty', 'pub'],
            default => throw new \InvalidArgumentException('Unsupported key type'),
        };
        $fields = [];
        foreach ($names as $name) {
            if (!is_string($key->{$name} ?? null) || $key->{$name} === '') {
                throw new \InvalidArgumentException('Invalid JWK member');
            }
            $fields[$name] = $key->{$name};
        }
        return self::encode(hash('sha256', json_encode($fields, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), true));
    }

    /** Encode bytes with the unpadded URL-safe alphabet. */
    public static function encode(#[\SensitiveParameter] string $bytes): string
    {
        return sodium_bin2base64($bytes, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    /** Reject empty or non-canonical segments, including nonzero unused bits. */
    public static function decode(#[\SensitiveParameter] mixed $input): string
    {
        if (!is_string($input) || $input === '') {
            throw new \InvalidArgumentException('Missing base64url segment');
        }
        try {
            return sodium_base642bin($input, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        } catch (\SodiumException) {
            throw new \InvalidArgumentException('Invalid base64url segment');
        }
    }
}
