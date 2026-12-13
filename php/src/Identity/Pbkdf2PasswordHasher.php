<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Crypto\Password;

/** PBKDF2-HMAC-SHA-256 with a random 128-bit salt. */
final readonly class Pbkdf2PasswordHasher implements PasswordHasherInterface
{
    private \Random\Randomizer $random;
    private const string ALGORITHM = 'pbkdf2-sha256';
    private const int HISTORICAL = 100000;
    /** Configure the work factor for new passwords. */
    public function __construct(
        /** Number of SHA-256 iterations per derivation. */
        public int $iterations = 600000,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
    ) {
        $this->random = new \Random\Randomizer($engine);
        if ($iterations < 1 || $iterations > 10000000) {
            throw new \InvalidArgumentException('Invalid PBKDF2 iterations');
        }
    }
    /** Generate a lowercase hexadecimal salt using this hasher's secure random source. */
    public function generateSalt(int $length = 16): string
    {
        if ($length < 1 || $length > 65536) {
            throw new \InvalidArgumentException('Expected between 1 and 65536 salt bytes');
        }
        return bin2hex($this->random->getBytes($length));
    }

    /** Derive a credential with explicit parameters. */
    public function hash(#[\SensitiveParameter] Secret $password): PasswordCredential
    {
        if ($password->expose() === '') {
            throw new \InvalidArgumentException('Empty password');
        }
        $salt = $this->generateSalt();
        return new PasswordCredential(Password::pbkdf2($password, $salt, $this->iterations), $salt, new PasswordHashParams(self::ALGORITHM, $this->iterations));
    }
    /** Accept historical records without parameters at their original work factor. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool
    {
        $params = $credential->params;
        if ($params !== null && $params->algorithm !== self::ALGORITHM) {
            return false;
        }
        $hash = Password::pbkdf2($password, $credential->salt, $params->iterations ?? self::HISTORICAL);
        return $hash->matches($credential->hash->expose()) && $password->expose() !== '';
    }
    /** Upgrade weaker work factors without reducing stronger ones. */
    public function needsRehash(#[\SensitiveParameter] PasswordCredential $credential): bool
    {
        $params = $credential->params;
        return ($params !== null && $params->algorithm !== self::ALGORITHM) || ($params->iterations ?? self::HISTORICAL) < $this->iterations;
    }
}
