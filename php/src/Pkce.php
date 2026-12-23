<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** RFC 7636 proof keys using S256 only. */
final class Pkce
{
    /** Shortest accepted verifier. */
    public const int MIN_LENGTH = 43;
    /** Longest accepted verifier. */
    public const int MAX_LENGTH = 128;
    /** RFC 7636 unreserved characters, without the length check. */
    public const string PATTERN = '/^[a-zA-Z0-9._~-]+$/D';

    /** Generate a random callback state with a UUIDv4 representation. */
    public static function generateState(\Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): Secret
    {
        return Store\OpaqueCredential::generate(new \Random\Randomizer($engine));
    }

    /**
     * Resolve an explicitly enabled transformation. Only S256 is enabled by default.
     * @param null|array<string,\Closure(Secret): string> $methods
     * @return null|\Closure(Secret): string
     */
    public static function method(?string $name = null, ?array $methods = null): ?\Closure
    {
        $methods ??= ['S256' => self::challenge(...)];
        $selected = $methods[$name ?? 'S256'] ?? null;
        return $selected instanceof \Closure ? $selected : null;
    }

    /** Validate syntax only. Call method() separately to require an enabled transformation. */
    public static function validChallenge(#[\SensitiveParameter] string $challenge, ?string $method = null): bool
    {
        return !in_array($method ?? 'S256', ['plain', 'S256'], true) || self::valid($challenge);
    }

    /** Create a verifier with 256 bits of entropy. */
    public static function generateVerifier(\Random\Randomizer $random = new \Random\Randomizer()): Secret
    {
        return new Secret(self::encode($random->getBytes(32)));
    }

    /** Check the length and alphabet without normalizing. */
    public static function valid(#[\SensitiveParameter] string $verifier): bool
    {
        return strlen($verifier) >= self::MIN_LENGTH && strlen($verifier) <= self::MAX_LENGTH && preg_match(self::PATTERN, $verifier) === 1;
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
    public static function verify(#[\SensitiveParameter] string $verifier, string $challenge, string $method = 'S256'): bool
    {
        return self::method($method) !== null && self::valid($verifier) && hash_equals($challenge, self::challenge(new Secret($verifier)));
    }

    private static function encode(#[\SensitiveParameter] string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
