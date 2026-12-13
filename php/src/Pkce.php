<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** RFC 7636 proof keys using S256 only. */
final class Pkce
{
    /** Create a verifier with 256 bits of entropy. */
    public static function generateVerifier(\Random\Randomizer $random = new \Random\Randomizer()): Secret
    {
        return new Secret(self::encode($random->getBytes(32)));
    }

    /** Check the length and alphabet without normalizing. */
    public static function valid(#[\SensitiveParameter] string $verifier): bool
    {
        return preg_match('/^[a-zA-Z0-9._~-]{43,128}$/D', $verifier) === 1;
    }

    /** Compute the base64url SHA-256 challenge. */
    public static function challenge(#[\SensitiveParameter] Secret $verifier): string
    {
        if (!self::valid($verifier->expose())) {
            throw new \InvalidArgumentException('Invalid PKCE verifier');
        }
        return self::encode(hash('sha256', $verifier->expose(), true));
    }

    /** Verify a presented code verifier against the recorded challenge. */
    public static function verify(#[\SensitiveParameter] string $verifier, string $challenge): bool
    {
        return self::valid($verifier) && hash_equals($challenge, self::challenge(new Secret($verifier)));
    }

    private static function encode(#[\SensitiveParameter] string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
