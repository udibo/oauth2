<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** @internal Keep one key memo per BFF, even when several BFFs share discovery storage. */
final readonly class BffDiscoveryCache implements DiscoveryCacheInterface
{
    public IdTokenKeyMemo $keys;

    public function __construct(private DiscoveryCacheInterface $discovery)
    {
        $this->keys = new IdTokenKeyMemo();
    }

    /** @param \Closure():\stdClass $load */
    public function resolve(string $issuer, \Closure $load): DiscoveryCacheEntry
    {
        return $this->discovery->resolve($issuer, $load);
    }
}
