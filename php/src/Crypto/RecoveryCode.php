<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Udibo\OAuth2\Secret;

/** MFA recovery code generation and lookup. */
final class RecoveryCode
{
    /** Number of normalized characters in one code. */
    public const int LENGTH = 16;
    /** The 32 unambiguous characters used in generated codes. */
    public const string ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    /** Generate 80 random bits in two groups. */
    public static function generate(\Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): Secret
    {
        $code = (new \Random\Randomizer($engine))->getBytesFromString(self::ALPHABET, self::LENGTH);
        return new Secret(substr($code, 0, 8) . '-' . substr($code, 8));
    }

    /** Remove separators and uppercase ASCII letters. */
    public static function normalize(#[\SensitiveParameter] Secret $code): Secret
    {
        return new Secret((string) preg_replace('/[^A-Z0-9]/', '', mb_strtoupper($code->expose(), 'UTF-8')));
    }

    /** Return the storage digest of a normalized code. */
    public static function hash(#[\SensitiveParameter] Secret $code): string
    {
        return hash('sha256', self::normalize($code)->expose());
    }

    /** Return the matching index for an atomic consume operation.
     * @param list<string> $hashes Stored SHA-256 digests.
     */
    public static function verify(#[\SensitiveParameter] Secret $code, #[\SensitiveParameter] array $hashes): ?int
    {
        $digest = self::hash($code);
        $match = null;
        foreach ($hashes as $index => $hash) {
            if (hash_equals($hash, $digest)) {
                $match = $index;
            }
        }
        return strlen(self::normalize($code)->expose()) !== self::LENGTH ? null : $match;
    }
}
