<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** An RFC 8628 authorization awaiting action on another device. */
final readonly class DevicePrompt
{
    /** Wrap the server's response without exposing either code in logs. */
    public function __construct(
        /** Polling credential for the client only. */
        #[\SensitiveParameter]
        public Secret $deviceCode,
        /** Code displayed to the user. */
        #[\SensitiveParameter]
        public Secret $userCode,
        /** Browser destination. */
        public string $verificationUri,
        /** Lifetime in seconds. */
        public int $expiresInSeconds,
        /** Minimum wait between polls in seconds. */
        public int $intervalSeconds,
        /** Optional URL carrying the user code. */
        #[\SensitiveParameter]
        public ?Secret $verificationUriComplete = null,
    ) {}
}
