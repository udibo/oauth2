<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** A resource identified by type and ID in a Udibo permission check. */
final readonly class CheckResource
{
    /** Name the resource exactly as registered with Udibo. */
    public function __construct(
        /** Resource type, for example organization. */
        public string $type,
        /** Resource identifier within that type. */
        public string $id,
    ) {}
}
