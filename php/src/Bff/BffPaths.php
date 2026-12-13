<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** Origin-relative authentication routes. */
final readonly class BffPaths
{
    /** Register distinct absolute paths without query strings. */
    public function __construct(
        /** Begin authorization. */
        public string $login = '/auth/login',
        /** Registered redirect target. */
        public string $callback = '/auth/callback',
        /** Browser-visible session state. */
        public string $session = '/auth/session',
        /** End the current session. */
        public string $logout = '/auth/logout',
        /** Provider logout receiver, when enabled. */
        public string $backchannel = '/auth/backchannel',
    ) {
        $paths = [$login,$callback,$session,$logout,$backchannel];
        if (count(array_unique($paths)) !== count($paths)) {
            throw new \InvalidArgumentException('Duplicate BFF paths');
        }
        foreach ($paths as $path) {
            if (!str_starts_with($path, '/') || str_starts_with($path, '//') || preg_match('/[\x00-\x20\x7f?#\\\\]/', $path) !== 0) {
                throw new \InvalidArgumentException('Invalid BFF path');
            }
        }
    }
}
