<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Reserve sign-in attempts before checking a credential. */
interface AccountLockoutInterface
{
    /** Read the current status without consuming an attempt. */
    public function status(string $userId): LockoutStatus;

    /** Count a pending attempt. Only the threshold reservation reports justLocked. */
    public function reserveAttempt(string $userId): LockoutFailureResult;

    /** Return true after giving back an unchecked attempt. Propagate storage errors. */
    public function releaseAttempt(string $userId): bool;

    /** Forget all attempts for this account. */
    public function reset(string $userId): void;
}
