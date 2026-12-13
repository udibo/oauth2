<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Cache public discovery documents only within one transport trust boundary. */
interface DiscoveryCacheInterface
{
    /**
     * Return a fresh entry or load validated metadata. Never retain a failed load.
     * @param \Closure():\stdClass $load Fetch and validate the issuer's discovery document.
     */
    public function resolve(string $issuer, \Closure $load): DiscoveryCacheEntry;
}
