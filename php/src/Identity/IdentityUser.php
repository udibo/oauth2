<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\{Text, UserInterface};

/** Reference account snapshot. Credentials never appear in the profile. */
final readonly class IdentityUser implements IdentityUserInterface, UserInterface
{
    /** Bind the application login and mailbox to a stable account ID. */
    public function __construct(
        private string $id,
        /** Optional login name, independent of the email. */
        public ?string $login,
        /** Current mailbox in the spelling stored by the application. */
        public ?string $email,
        /** Whether this exact mailbox was verified. */
        public bool $emailVerified = false,
    ) {
        if ($id === '' || ($login !== null && Text::trim($login) === '') || ($email !== null && Text::trim($email) === '') || ($email === null && $login === null) || ($emailVerified && $email === null)) {
            throw new \InvalidArgumentException('Invalid identity profile');
        }
    }

    /** Stable account identifier. */
    public function id(): string
    {
        return $this->id;
    }

    /** Login name for introspection, if present. */
    public function username(): ?string
    {
        return $this->login;
    }
}
