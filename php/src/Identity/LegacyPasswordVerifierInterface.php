<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** An explicitly enabled verifier for passwords imported from another system. */
interface LegacyPasswordVerifierInterface
{
    /** Stable non-secret audit label. */
    public function id(): string;
    /** Check encoding and resource limits before attempting a derivation. */
    public function canVerify(#[\SensitiveParameter] Secret $stored): bool;
    /** Compare a password or throw PasswordNotCheckedException if verification is unavailable. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool;
}
