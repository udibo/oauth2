<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Token response exposed only to the configured mapping callback. */
final readonly class OAuth2TokenResult
{
    /** Token response exposed only to the configured mapping callback. */
    public function __construct(
        /** Access token for the upstream profile. */
        #[\SensitiveParameter]
        public Secret $accessToken,
        /** Complete sensitive token response encoded as JSON. */
        #[\SensitiveParameter]
        public Secret $raw,
    ) {}
}
