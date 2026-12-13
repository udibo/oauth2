<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Minimal immutable application user for reference adapters. */
final readonly class User implements UserInterface
{
    /** Create a user with a stable subject and optional username. */
    public function __construct(private string $id, private ?string $username = null)
    {
        if ($id === '' || $username === '') {
            throw new \InvalidArgumentException('Expected nonempty identity values');
        }
    }

    /** Return the user subject. */
    public function id(): string
    {
        return $this->id;
    }

    /** Return the login name, when recorded. */
    public function username(): ?string
    {
        return $this->username;
    }
}
