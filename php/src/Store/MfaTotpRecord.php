<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** Snapshot of a user's current and in-progress TOTP enrollments. */
final readonly class MfaTotpRecord
{
    /** Keep the active credential until confirmation succeeds. */
    public function __construct(
        /** Active authenticator seed. */
        #[\SensitiveParameter]
        public ?Secret $secretBase32 = null,
        /** Greatest accepted time step for this credential. */
        public ?int $lastStep = null,
        /** Unconfirmed replacement seed. */
        #[\SensitiveParameter]
        public ?Secret $pendingSecretBase32 = null,
    ) {}
}
