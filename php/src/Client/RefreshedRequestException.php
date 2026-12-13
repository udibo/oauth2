<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** A resource request failed after rotation. Persist the new credentials before retrying. */
final class RefreshedRequestException extends \RuntimeException
{
    /** Carry the successful refresh without retaining the transport exception or request. */
    public function __construct(
        /** Credentials issued before the transport failed. */
        #[\SensitiveParameter]
        public readonly TokenBundle $tokens,
    ) {
        parent::__construct('Resource request failed after token refresh');
    }
}
