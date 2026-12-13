<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\ClientInterface;

/**
 * Revoke every descendant of a replayed authorization code.
 * @template-contravariant TClient of ClientInterface
 */
interface CodeRevocationInterface
{
    /**
     * Require a match for each supplied guard before revoking anything.
     * @param TClient|null $client
     */
    public function revokeCode(#[\SensitiveParameter] string $code, ?ClientInterface $client = null, #[\SensitiveParameter] ?string $codeVerifierHash = null): bool;
}
