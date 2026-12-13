<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\TokenBundle;

/** A browser session. Provider subject and session id stay on the token bundle even when user claims are replaced locally. */
final readonly class SessionData
{
    /** Construct a session with the absolute sign-in time and latest token update. */
    public function __construct(
        /** Current credentials, retained on the server. */
        #[\SensitiveParameter]
        public TokenBundle $tokens,
        /** Immutable start of the session lifetime. */
        public \DateTimeImmutable $createdAt,
        /** Time of the latest successful exchange. */
        public \DateTimeImmutable $updatedAt,
        /** Claims visible to this browser. */
        public ?\stdClass $user = null,
        /** Verified OpenID Provider issuer. */
        public ?string $issuer = null,
    ) {}
}
