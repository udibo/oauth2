<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Account whose lock has been cleared. */
final readonly class AccountUnlocked
{
    /** Identify the unlocked account. */
    public function __construct(
        /** Account identifier. */
        public string $userId,
    ) {}
}
