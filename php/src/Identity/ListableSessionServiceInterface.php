<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Optional capability for an authoritative session management screen. */
interface ListableSessionServiceInterface
{
    /** @return list<SessionSummary> Only this user's live sessions, most recently active first. */
    public function listByUser(string $userId): array;
}
