<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\UserInterface;

/**
 * Resolve a subject or authenticate a presented password.
 * Enforce any required MFA before returning a user or decline password authentication.
 * @template-covariant TUser of UserInterface
 */
interface UserServiceInterface
{
    /** @return TUser|null User for this stable identifier, if present. */
    public function get(string $id): ?UserInterface;

    /** @return TUser|null User authenticated by these credentials, if any. */
    public function getAuthenticated(string $username, #[\SensitiveParameter] string $password): ?UserInterface;
}
