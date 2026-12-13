<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** Sign-out result. A provider redirect may include a private ID token hint. */
final readonly class LogoutRedirect
{
    /** Local sign-out needs no URL when the provider has no logout endpoint. */
    public function __construct(
        /** Reveal only in a redirect to the initiating browser. */
        #[\SensitiveParameter]
        public ?Secret $url = null,
    ) {}
}
