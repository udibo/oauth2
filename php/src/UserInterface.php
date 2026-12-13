<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** An application user. The stable identifier determines the subject. */
interface UserInterface
{
    /** Return a stable, nonempty identifier that is never reassigned or used as a client ID. */
    public function id(): string;

    /** Return a username for introspection when available. */
    public function username(): ?string;
}
