<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** The immutable public challenge and its relying-party and user bindings. */
final readonly class PasskeyChallenge
{
    /** Bind a WebAuthn operation to an expiry and, for registration, a user. */
    public function __construct(
        /** Base64url bytes to be signed by the browser. */
        public string $challenge,
        /** Operation that issued the challenge. */
        public PasskeyCeremonyKind $ceremony,
        /** Relying-party identifier. */
        public string $rpId,
        /** Exclusive wall-clock expiry. */
        public \DateTimeImmutable $expiresAt,
        /** Bound application user, absent for discoverable authentication. */
        public ?string $userId = null,
    ) {
        if ($challenge === '' || $rpId === '' || $userId === '' || ($ceremony === PasskeyCeremonyKind::Registration && $userId === null)) {
            throw new \InvalidArgumentException('Invalid ceremony binding');
        }
    }
}
