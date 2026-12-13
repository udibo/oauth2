<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Browser-facing session snapshot. Pass only claims the browser may read. */
final readonly class SessionState
{
    private function __construct(
        /** Whether the backing session is active. */
        public bool $isAuthenticated,
        /** Application-selected claims. */
        public ?\stdClass $user,
        /** Whole seconds remaining on the access token when known. */
        public ?int $sessionExpiresIn,
        /** Application sign-out destination when available. */
        public ?string $logoutUrl,
    ) {}

    /** Create a signed-out snapshot without retaining state between workers. */
    public static function signedOut(): self
    {
        return new self(false, null, null, null);
    }

    /** Represent a live session, clamping an expired access token to zero seconds. */
    public static function signedIn(?\stdClass $user = null, ?int $sessionExpiresIn = null, ?string $logoutUrl = null): self
    {
        return new self(true, $user, $sessionExpiresIn === null ? null : max(0, $sessionExpiresIn), $logoutUrl);
    }

    /** @internal Match the BFF JSON contract, omitting unknown scheduling hints. */
    public function browserResponse(): \stdClass
    {
        $body = (object) ['isAuthenticated' => $this->isAuthenticated,'user' => $this->user];
        if ($this->sessionExpiresIn !== null) {
            $body->sessionExpiresIn = $this->sessionExpiresIn;
        }
        if ($this->logoutUrl !== null) {
            $body->logoutUrl = $this->logoutUrl;
        }
        return $body;
    }
}
