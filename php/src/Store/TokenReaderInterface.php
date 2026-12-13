<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, Token, UserInterface};

/**
 * Resolve an access credential for a resource server.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
interface TokenReaderInterface
{
    /** @return Token<TClient,TUser>|null Resolved token or null when not recognized. */
    public function getToken(#[\SensitiveParameter] string $accessToken): ?Token;
}
