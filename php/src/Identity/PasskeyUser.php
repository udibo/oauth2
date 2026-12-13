<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Account to bind to a new credential. */
final readonly class PasskeyUser
{
    /** Create a WebAuthn account descriptor. */
    public function __construct(
        /** Opaque user handle, up to 64 UTF-8 bytes. */
        public string $id,
        /** Account label. */
        public string $name,
        /** Friendly name shown by the authenticator. */
        public ?string $displayName = null,
    ) {
        if ($id === '' || strlen($id) > 64 || !mb_check_encoding($id, 'UTF-8')) {
            throw new \InvalidArgumentException('Invalid user handle');
        }
    }
}
