<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** Provider identifiers from a verified OpenID Connect logout token. */
final readonly class LogoutTokenSubject
{
    /** At least one provider identifier is required. */
    public function __construct(
        /** Provider subject, independent of any local account alias. */
        public ?string $sub,
        /** Provider session identifier. */
        #[\SensitiveParameter]
        public ?Secret $sid,
    ) {
        if (($sub === null && $sid === null) || $sub === '' || $sid?->expose() === '') {
            throw new \InvalidArgumentException('Missing logout subject or session');
        }
    }

    /** Compare only within the originating issuer and client. A provider session id takes precedence. */
    public function matches(?string $providerSubject, #[\SensitiveParameter] ?Secret $providerSession): bool
    {
        if ($this->sid !== null && $providerSession !== null) {
            return $this->sid->matches($providerSession->expose());
        }
        return $this->sub !== null && $this->sub === $providerSubject;
    }
}
