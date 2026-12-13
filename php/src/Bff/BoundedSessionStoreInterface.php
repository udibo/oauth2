<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** Storage enforcing a lifetime. The BFF also caps age from the original sign-in. */
interface BoundedSessionStoreInterface extends SessionStoreInterface
{
    /** Maximum age in seconds from record creation or cookie issuance. */
    public function maxAgeSeconds(): int;
}
