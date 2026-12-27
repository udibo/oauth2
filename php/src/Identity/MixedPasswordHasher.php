<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Crypto\Password;

/** Read both formats. Rolling back writes preserves existing Argon2id credentials. */
final readonly class MixedPasswordHasher implements PasswordHasherInterface
{
    private bool $writeArgon2id;
    private bool $migrateFromArgon2id;
    private Argon2idPasswordHasher $argon;
    private Pbkdf2PasswordHasher $pbkdf2;

    /** Enable Argon2id writes or explicitly request migration back to PBKDF2. */
    public function __construct(mixed $writeArgon2id = false, mixed $migrateFromArgon2id = false, int $iterations = 600000)
    {
        if (!is_bool($writeArgon2id) || !is_bool($migrateFromArgon2id)) {
            throw new \InvalidArgumentException('Password migration options must be boolean');
        }
        $this->writeArgon2id = $writeArgon2id;
        $this->migrateFromArgon2id = $migrateFromArgon2id;
        if ($writeArgon2id && $migrateFromArgon2id) {
            throw new \InvalidArgumentException('Conflicting migration directions');
        }
        $this->argon = new Argon2idPasswordHasher();
        $this->pbkdf2 = new Pbkdf2PasswordHasher($iterations);
    }

    /** Spend the full verification budget on account creation and dummy sign-ins. */
    public function hash(#[\SensitiveParameter] Secret $password): PasswordCredential
    {
        if ($password->expose() === '') {
            throw new \InvalidArgumentException('Empty password');
        }
        return $this->work($password, null)[0];
    }

    /** Compare only the profile the row names, after running every profile. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool
    {
        if ($password->expose() === '') {
            $this->hash(new Secret('timing padding'));
            return false;
        }
        return $this->work($password, $credential)[1];
    }

    /** @return array{PasswordCredential,bool} */
    private function work(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] ?PasswordCredential $row): array
    {
        $salt = random_bytes(16);
        $text = bin2hex($salt);
        $p = $row?->params;
        $budget = $this->pbkdf2->iterations;
        $cost = $p->iterations ?? 100000;
        $pb = $row !== null && ($p === null || ($p->algorithm === 'pbkdf2-sha256' && $p->settings === null))
            && $cost > 0 && $cost <= $budget;
        $expected = $row?->hash->expose() ?? str_repeat('0', 64);
        $n = $pb ? $cost : $budget;
        $digest = Password::pbkdf2($password, $pb ? $row->salt : $text, $n);
        Password::pbkdf2($password, $text, $budget - $n + 1);
        $match = $digest->matches($expected) && $pb;
        $params = new PasswordHashParams('pbkdf2-sha256', $budget);
        $argon = $row !== null && $p?->algorithm === 'argon2id' && $p->iterations === 2
            && preg_match('/^[0-9a-f]{32}$/D', $row->salt) === 1 && preg_match('/^[0-9a-f]{64}$/D', $expected) === 1;
        $raw = $argon ? hex2bin($row->salt) : $salt;
        foreach ([19456, 32768, 65536] as $memory) {
            $value = new Secret(bin2hex(sodium_crypto_pwhash(32, $password->expose(), $raw === false ? $salt : $raw, 2, $memory * 1024, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13)));
            $settings = "v=19,m=$memory,p=1";
            if ($value->matches($expected) && $argon && $p->settings === $settings) {
                $match = true;
            }
            if ($this->writeArgon2id && $memory === 32768) {
                $digest = $value;
                $params = new PasswordHashParams('argon2id', 2, $settings);
            }
        }
        return [new PasswordCredential($digest, $text, $params), $match];
    }

    /** Check only after the password has verified. */
    public function needsRehash(#[\SensitiveParameter] PasswordCredential $credential): bool
    {
        if ($credential->params?->algorithm === 'argon2id') {
            return $this->migrateFromArgon2id || ($this->writeArgon2id && $this->argon->needsRehash($credential));
        }
        return ($credential->params === null || $credential->params->algorithm === 'pbkdf2-sha256')
            && ($this->writeArgon2id || $this->pbkdf2->needsRehash($credential));
    }
}
