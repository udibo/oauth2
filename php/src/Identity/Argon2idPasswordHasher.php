<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Native Argon2id using one synchronous sodium derivation per PHP worker. */
final readonly class Argon2idPasswordHasher implements PasswordHasherInterface
{
    private const string SETTINGS = 'v=19,m=32768,p=1';

    private function derive(#[\SensitiveParameter] Secret $password, string $salt, int $memory): Secret
    {
        return new Secret(bin2hex(sodium_crypto_pwhash(32, $password->expose(), $salt, 2, $memory * 1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13)));
    }

    /** Create a 32 MiB credential with a 16-byte random salt. */
    public function hash(#[\SensitiveParameter] Secret $password): PasswordCredential
    {
        if ($password->expose() === '') {
            throw new \InvalidArgumentException('Empty password');
        }
        $salt = random_bytes(16);
        return new PasswordCredential($this->derive($password, $salt, 32768), bin2hex($salt), new PasswordHashParams('argon2id', 2, self::SETTINGS));
    }

    /** Read the 64 MiB interactive PHC format from Crypto\Password::hash without the original password. */
    public static function fromSodium(#[\SensitiveParameter] Secret $stored): PasswordCredential
    {
        if (preg_match('~^\$argon2id\$v=19\$m=65536,t=2,p=1\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})$~D', $stored->expose(), $parts) !== 1) {
            throw new \InvalidArgumentException('Expected an interactive sodium Argon2id password hash');
        }
        $salt = sodium_base642bin($parts[1], SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING);
        $digest = sodium_base642bin($parts[2], SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING);
        return new PasswordCredential(new Secret(bin2hex($digest)), bin2hex($salt), new PasswordHashParams('argon2id', 2, 'v=19,m=65536,p=1'));
    }

    /** Check only bounded v19 profiles and canonical hex. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool
    {
        $params = $credential->params;
        $memory = match ($params?->settings) {
            'v=19,m=19456,p=1' => 19456,
            self::SETTINGS => 32768,
            'v=19,m=65536,p=1' => 65536,
            default => 0,
        };
        if ($password->expose() === '') {
            $this->hash(new Secret('timing padding'));
            return false;
        }
        if ($memory === 0 || $params->algorithm !== 'argon2id' || $params->iterations !== 2
            || preg_match('/^[0-9a-f]{32}$/D', $credential->salt) !== 1
            || preg_match('/^[0-9a-f]{64}$/D', $credential->hash->expose()) !== 1) {
            $this->hash($password);
            return false;
        }
        $salt = hex2bin($credential->salt);
        return $salt !== false && $this->derive($password, $salt, $memory)->matches($credential->hash->expose());
    }

    /** Raise smaller memory profiles on successful verification. */
    public function needsRehash(#[\SensitiveParameter] PasswordCredential $credential): bool
    {
        return $credential->params?->settings === 'v=19,m=19456,p=1';
    }
}
