<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Identity\IdentityUser;

/** @internal Projection and index shared by the two identity stores. */
final class IdentityProfile
{
    /** @param array<array-key,mixed> $profile */
    public static function create(array $profile, \Random\Randomizer $random): IdentityUser
    {
        $login = $profile['login'] ?? $profile['username'] ?? $profile['identifier'] ?? null;
        $email = $profile['email'] ?? null;
        if (($login !== null && !is_string($login)) || ($email !== null && !is_string($email))) {
            throw new \InvalidArgumentException('Expected text identity keys');
        }
        return new IdentityUser(OpaqueCredential::generate($random)->expose(), $login, $email);
    }

    /** @return list<string> */
    public static function keys(IdentityUser $user): array
    {
        $keys = [];
        foreach ([$user->login, $user->email] as $value) {
            if ($value !== null) {
                $keys[] = self::key($value);
            }
        }
        return array_values(array_unique($keys));
    }

    public static function key(string $value): string
    {
        return hash('sha256', $value);
    }
}
