<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\TokenBundle;

/** A browser session. Provider subject and session id stay on the token bundle even when user claims are replaced locally. */
final readonly class SessionData
{
    /** Browser claims with any copy of the provider session identifier wrapped. */
    public ?\stdClass $user;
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
        ?\stdClass $user = null,
        /** Verified OpenID Provider issuer. */
        public ?string $issuer = null,
    ) {
        if ($user !== null && is_string($user->sid ?? null) && $tokens->providerSession?->matches($user->sid) === true) {
            $user = clone $user;
            $user->sid = $tokens->providerSession;
        }
        $this->user = $user;
    }

    /** Return the original browser claim values for an explicit response or storage boundary. */
    public function userClaims(): ?\stdClass
    {
        $user = $this->user;
        $sid = $this->tokens->providerSession;
        if ($user !== null && $sid !== null && ($user->sid ?? null) === $sid) {
            $user = clone $user;
            $user->sid = $sid->expose();
        }
        return $user;
    }
}
