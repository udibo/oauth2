<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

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

    /** Write the selected format only. */
    public function hash(#[\SensitiveParameter] Secret $password): PasswordCredential
    {
        return ($this->writeArgon2id ? $this->argon : $this->pbkdf2)->hash($password);
    }

    /** Dispatch once on the stored algorithm. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool
    {
        if ($password->expose() === '') {
            $this->hash(new Secret('timing padding'));
            return false;
        }
        return ($credential->params?->algorithm === 'argon2id' ? $this->argon : $this->pbkdf2)->verify($password, $credential);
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
