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
    private const string EQUALIZATION_SALT = '00000000000000000000000000000000';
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

    /** Derive a credential with explicit parameters and the verification work budget. */
    public function hash(#[\SensitiveParameter] Secret $password): PasswordCredential
    {
        if ($password->expose() === '') {
            throw new \InvalidArgumentException('Empty password');
        }
        $salt = $this->generateSalt();
        $hash = Password::pbkdf2($password, $salt, $this->iterations);
        $this->spendRemainingWork($password, $this->iterations);
        return new PasswordCredential($hash, $salt, new PasswordHashParams(self::ALGORITHM, $this->iterations));
    }
    /** Accept historical records at their original work factor, then fill to the current budget. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool
    {
        $params = $credential->params;
        if ($params !== null && ($params->algorithm !== self::ALGORITHM || $params->settings !== null || $params->iterations < 1 || $params->iterations > 10000000)) {
            $this->spendRemainingWork($password, 0);
            return false;
        }
        $completedIterations = $params->iterations ?? self::HISTORICAL;
        $hash = Password::pbkdf2($password, $credential->salt, $completedIterations);
        $verified = $hash->matches($credential->hash->expose()) && $password->expose() !== '';
        $this->spendRemainingWork($password, $completedIterations);
        return $verified;
    }
    private function remainingIterations(int $completedIterations): int
    {
        if ($completedIterations <= 0) {
            return $this->iterations;
        }
        if ($completedIterations > $this->iterations) {
            return 0;
        }
        return $this->iterations - $completedIterations + 1;
    }
    private function spendRemainingWork(#[\SensitiveParameter] Secret $password, int $completedIterations): void
    {
        $remainingIterations = $this->remainingIterations($completedIterations);
        if ($remainingIterations > 0) {
            Password::pbkdf2($password, self::EQUALIZATION_SALT, $remainingIterations);
        }
    }
    /** Upgrade weaker work factors without reducing stronger ones. */
    public function needsRehash(#[\SensitiveParameter] PasswordCredential $credential): bool
    {
        $params = $credential->params;
        return ($params !== null && $params->algorithm !== self::ALGORITHM) || ($params->iterations ?? self::HISTORICAL) < $this->iterations;
    }
}
