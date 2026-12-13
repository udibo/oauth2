<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Secret;

/** Session storage scoped to an issuer and relying party. */
interface SessionStoreInterface
{
    /** Default absolute lifetime of fourteen days. */
    public const DEFAULT_MAX_AGE_SECONDS = 1209600;
    /** Create a fresh session and return its cookie. */
    public function create(#[\SensitiveParameter] SessionData $session): Secret;
    /** Read an active session or return null. */
    public function read(#[\SensitiveParameter] string $cookie): ?SessionData;
    /** Replace an active session and return the cookie to send. */
    public function update(#[\SensitiveParameter] string $cookie, #[\SensitiveParameter] SessionData $session): Secret;
    /** End this session. A browser must also clear its cookie. */
    public function destroy(#[\SensitiveParameter] string $cookie): void;
}
