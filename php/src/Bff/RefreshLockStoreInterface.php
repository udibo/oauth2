<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Secret;

/** Per-session serialization of token renewal. */
interface RefreshLockStoreInterface extends SessionStoreInterface
{
    /**
     * Read again inside the callback and commit changes through its lease.
     * @throws SessionUnavailable If the session has already ended.
     * @template T
     * @param \Closure(RefreshLeaseInterface):T $refresh
     * @return T
     */
    public function withRefreshLock(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] \Closure $refresh): mixed;
}
