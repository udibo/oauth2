<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

/** RFC 9449 nonce policy for the authorization server. */
interface DpopNonceInterface
{
    /** Create a fresh nonce to send in DPoP-Nonce. */
    public function issue(): string;

    /** Validate a presented nonce, including freshness. */
    public function accepts(#[\SensitiveParameter] string $nonce): bool;
}
