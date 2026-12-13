<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** A tagged RFC 8628 lookup. The two code spaces are independent. */
final readonly class DeviceAuthorizationKey
{
    private function __construct(
        /** True for a human-entered user code, false for a device credential. */
        public bool $byUserCode,
        /** Presented code in its original form. */
        #[\SensitiveParameter]
        public Secret $code,
    ) {
        if ($code->expose() === '') {
            throw new \InvalidArgumentException('Missing device authorization key');
        }
    }

    /** Select the device-code index. */
    public static function device(#[\SensitiveParameter] string $code): self
    {
        return new self(false, new Secret($code));
    }

    /** Select the user-code index. */
    public static function user(#[\SensitiveParameter] string $code): self
    {
        return new self(true, new Secret($code));
    }
}
