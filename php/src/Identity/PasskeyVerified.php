<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Store\Passkey;

/** Successful assertion after the store accepted the credential state. */
final readonly class PasskeyVerified
{
    /** Record the verified result. */
    public function __construct(
        /** Authenticated account. */
        public string $userId,
        /** Credential with updated counter and backup state. */
        public Passkey $passkey,
        /** Whether the authenticator verified its user locally. */
        public bool $userVerified,
    ) {}
}
