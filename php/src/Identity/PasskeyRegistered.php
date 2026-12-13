<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Store\Passkey;

/** Successful registration after the store accepted the credential state. */
final readonly class PasskeyRegistered
{
    /** Record the verified result. */
    public function __construct(

        /** Credential with updated counter and backup state. */
        public Passkey $passkey,
        /** Whether the authenticator verified its user locally. */
        public bool $userVerified,
    ) {}
}
