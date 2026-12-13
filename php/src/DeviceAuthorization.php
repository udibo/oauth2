<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * RFC 8628 authorization as issued or read through one of its two credentials.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface = never
 */
final readonly class DeviceAuthorization
{
    /**
     * Construct the current authorization state.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function __construct(
        /** Polling credential, empty on a user-code lookup. */
        #[\SensitiveParameter]
        public Secret $deviceCode,
        /** Human-readable credential, empty on a device-code lookup. */
        #[\SensitiveParameter]
        public Secret $userCode,
        /** Exclusive expiry. */
        public \DateTimeImmutable $expiresAt,
        /** Registered client. */
        public ClientInterface $client,
        /** Required seconds between polls. */
        public int $intervalSeconds,
        /** Requested or granted scope. */
        public ?Scope $scope = null,
        /** Whether an owner approved this grant. */
        public bool $authorized = false,
        /** Owner who approved the grant. */
        public ?UserInterface $user = null,
        /** Whether the owner refused the request. */
        public bool $denied = false,
        /** Time at which the server recorded the last poll. */
        public ?\DateTimeImmutable $lastPolled = null,
    ) {
        if (($authorized && $denied) || $authorized !== ($user !== null) || $intervalSeconds < 0) {
            throw new \InvalidArgumentException('Invalid device authorization');
        }
    }

    /** Use the device code when available, otherwise the user code. */
    public function key(): DeviceAuthorizationKey
    {
        return $this->deviceCode->expose() === ''
            ? DeviceAuthorizationKey::user($this->userCode->expose())
            : DeviceAuthorizationKey::device($this->deviceCode->expose());
    }
}
