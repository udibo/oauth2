<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Redirection and state to retain in separate locations. */
final readonly class ExternalAuthStartResult
{
    /** Redirection and state to retain in separate locations. */
    public function __construct(
        /** Redirect the initiating browser to this URL. */
        #[\SensitiveParameter]
        public Secret $url,
        /** Keep in the session or a sealed cookie and consume once. */
        public ExternalAuthTransient $transient,
    ) {}
}
