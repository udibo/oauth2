<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Udibo\OAuth2\Secret;

/** MFA recovery code generation and lookup. */
final class RecoveryCode
{
    /** The 32 unambiguous characters used in generated codes. */
    public const string ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    /** Generate 80 random bits in two groups. */
    public static function generate(): Secret
    {
        $code = (new \Random\Randomizer())->getBytesFromString(self::ALPHABET, 16);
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
        return strlen(self::normalize($code)->expose()) !== 16 ? null : $match;
    }
}
