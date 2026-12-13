<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** End sessions authoritatively across workers after credential changes. */
interface RevocableSessionServiceInterface
{
    /** Revoke all live sessions owned by the user. Count each session once across concurrent calls. */
    public function revokeAllByUser(string $userId): int;

    /** Revoke and count the user's live sessions except that user's selected record. */
    public function revokeOthers(string $userId, string $keepSessionId): int;
}
