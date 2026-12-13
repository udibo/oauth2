<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Native password hashing policy for sign-up and migration. */
interface PasswordHasherInterface
{
    /** Derive a credential with a fresh salt. */
    public function hash(#[\SensitiveParameter] Secret $password): PasswordCredential;
    /** Check a presented password in constant time. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] PasswordCredential $credential): bool;
    /** Whether successful verification should trigger a conditional upgrade. */
    public function needsRehash(#[\SensitiveParameter] PasswordCredential $credential): bool;
}
