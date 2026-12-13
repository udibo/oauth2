<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** One authorization request. Reveal its URL only to the initiating browser. */
final readonly class LoginRedirect
{
    /** Bind the redirect destination to the pending request. */
    public function __construct(
        /** Authorization URL containing the state. */
        #[\SensitiveParameter]
        public Secret $url,
        /** Unpredictable callback binding. */
        #[\SensitiveParameter]
        public Secret $state,
    ) {}
}
