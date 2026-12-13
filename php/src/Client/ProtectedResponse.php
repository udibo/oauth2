<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Http\Message\ResponseInterface;

/** Resource response together with any replacement credentials issued during the request. */
final readonly class ProtectedResponse
{
    /** Persist the returned tokens before making another request. */
    public function __construct(
        /** The resource server's response. */
        public ResponseInterface $response,
        /** The credentials in effect after any refresh. */
        #[\SensitiveParameter]
        public TokenBundle $tokens,
    ) {}
}
