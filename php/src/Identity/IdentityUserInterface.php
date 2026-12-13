<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Minimal account identity shared by sign-in and credential management. */
interface IdentityUserInterface
{
    /** Return an immutable, nonempty account identifier. */
    public function id(): string;
}
