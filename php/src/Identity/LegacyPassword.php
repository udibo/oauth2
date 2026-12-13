<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Select a configured verifier without falling through after a mismatch. */
final class LegacyPassword
{
    /**
     * Return the first verifier which recognizes the imported credential.
     * @param list<LegacyPasswordVerifierInterface> $verifiers
     */
    public static function find(array $verifiers, #[\SensitiveParameter] Secret $stored): ?LegacyPasswordVerifierInterface
    {
        foreach ($verifiers as $verifier) {
            try {
                if ($verifier->canVerify($stored)) {
                    return $verifier;
                }
            } catch (\Throwable) {
                continue;
            }
        }
        return null;
    }
    /**
     * Reject ordinary verifier failures. Preserve the distinction between a rejection and no check.
     * @param list<LegacyPasswordVerifierInterface> $verifiers
     */
    public static function verify(array $verifiers, #[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        $verifier = self::find($verifiers, $stored);
        try {
            return $password->expose() !== '' && $stored->expose() !== '' && $verifier?->verify($password, $stored) === true;
        } catch (PasswordNotCheckedException $e) {
            throw $e;
        } catch (\Throwable) {
            return false;
        }
    }
}
