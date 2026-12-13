<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\ErrorCode;

/** A callback refusal with a fixed description, safe to render in the browser. */
final readonly class BffCallbackError
{
    /** Describe a callback outcome without exposing upstream details or a cause. */
    public function __construct(
        /** OAuth error code. */
        public ErrorCode|OidcCallbackErrorCode $error,
        /** Public explanation supplied by the handler. */
        public string $errorDescription,
    ) {}
}
