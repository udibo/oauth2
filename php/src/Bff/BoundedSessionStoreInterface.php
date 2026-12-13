<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** Storage enforcing an absolute lifetime. */
interface BoundedSessionStoreInterface extends SessionStoreInterface
{
    /** Maximum time after creation in seconds. */
    public function maxAgeSeconds(): int;
}
