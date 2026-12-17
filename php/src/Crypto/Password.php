<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Udibo\OAuth2\Secret;

/** Password hashing and bounded verification for imported credentials. */
final class Password
{
    /** @internal An Argon2id hash with the parameters of hash(); its password is discarded, so nothing verifies against it in practice. */
    public const UNKNOWN_ACCOUNT_HASH = '$argon2id$v=19$m=65536,t=2,p=1$nlH/SScdVEnh+dwq50oF7w$40LhWdPWt3oIbMeyHGXXWIEBoGP5enhGp8DD35gCVxY';

    /** @internal Spend exactly one verification on a missing account so its response time matches a wrong password. */
    public static function verifyUnknown(#[\SensitiveParameter] Secret $password): void
    {
        self::verify($password, new Secret(self::UNKNOWN_ACCOUNT_HASH));
    }

    /** Derive a 32-byte PBKDF2-HMAC-SHA-256 credential as lowercase hexadecimal. */
    public static function pbkdf2(#[\SensitiveParameter] Secret $password, string $salt, int $iterations = 600000): Secret
    {
        if ($iterations < 1 || $iterations > 10000000) {
            throw new \InvalidArgumentException('Invalid PBKDF2 work factor');
        }
        return new Secret(hash_pbkdf2('sha256', $password->expose(), $salt, $iterations, 64));
    }

    /** Hash a new nonempty password with libsodium's interactive Argon2id profile. */
    public static function hash(#[\SensitiveParameter] Secret $password): Secret
    {
        if ($password->expose() === '') {
            throw new \InvalidArgumentException('Empty password');
        }
        return new Secret(sodium_crypto_pwhash_str($password->expose(), SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE));
    }

    /** Verify nonempty passwords against bounded bcrypt or Argon2i/id credentials. */
    public static function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        return $password->expose() !== '' && self::matchesHash($password, $stored);
    }

    /** @internal Check legacy encodings for migration. Authentication additionally rejects empty input. */
    private static function matchesHash(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        $hash = $stored->expose();
        if (preg_match('/^\$2[aby]\$([0-9]{2})\$[.\/a-zA-Z0-9]{53}$/D', $hash, $m) === 1) {
            return (int) $m[1] <= 14 && !str_contains($password->expose(), "\0") && password_verify($password->expose(), $hash);
        }
        if (strlen($hash) > 1024 || preg_match('/^\$argon2i(?:d)?\$(?:v=(?:16|19)\$)?m=([0-9]+),t=([0-9]+),p=([0-9]+)\$[a-zA-Z0-9+\/]+\$[a-zA-Z0-9+\/]+$/D', $hash, $m) !== 1
            || (int) $m[1] > 262144 || (int) $m[2] > 10 || (int) $m[3] > 8) {
            return false;
        }
        if (str_starts_with($hash, '$argon2id$v=19$')) {
            return sodium_crypto_pwhash_str_verify($hash, $password->expose());
        }
        return password_verify($password->expose(), $hash);
    }

    /** Decode a PHC string for the import adapter without invoking a password hash.
     * @return array{id:string,params:array<string,string>,version?:int,salt_hex?:string,hash_hex?:string}|null
     */
    public static function parsePhc(#[\SensitiveParameter] Secret $encoded): ?array
    {
        $fields = explode('$', $encoded->expose(), 7);
        if (array_shift($fields) !== '' || ($fields[0] ?? '') === '') {
            return null;
        }
        $result = ['id' => array_shift($fields), 'params' => []];
        if (str_starts_with($fields[0] ?? '', 'v=')) {
            $result['version'] = (int) substr(array_shift($fields), 2);
        }
        if (str_contains($fields[0] ?? '', '=')) {
            foreach (explode(',', array_shift($fields)) as $pair) {
                $parts = explode('=', $pair, 2);
                if (isset($parts[1])) {
                    $result['params'][$parts[0]] = $parts[1];
                }
            }
        }
        foreach (['salt_hex', 'hash_hex'] as $index => $field) {
            if (isset($fields[$index]) && $fields[$index] !== '') {
                $bytes = base64_decode($fields[$index], true);
                if ($bytes === false) {
                    return null;
                }
                $result[$field] = bin2hex($bytes);
            }
        }
        return $result;
    }
}
