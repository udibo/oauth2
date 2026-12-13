<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Secret;

/** Temporary authority to modify a single active session during refresh. */
interface RefreshLeaseInterface
{
    /** Commit the refreshed tokens under the current lease or throw if it was lost. */
    public function update(#[\SensitiveParameter] SessionData $session): Secret;
    /** End this session only if the refresh credential is still current. */
    public function destroy(#[\SensitiveParameter] string $refreshToken): bool;
}
