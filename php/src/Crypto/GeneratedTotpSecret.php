<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Udibo\OAuth2\Secret;

/** Two representations of the same freshly generated TOTP key. */
final readonly class GeneratedTotpSecret
{
    /** Raw key for Totp::code and Totp::verify. */
    public Secret $secret;
    /** Decode the authenticator representation once. */
    public function __construct(
        /** Unpadded text for manual entry and provisioning. */
        #[\SensitiveParameter]
        public Secret $base32,
    ) {
        $this->secret = Totp::decode($base32->expose());
    }
}
