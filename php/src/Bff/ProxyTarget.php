<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** @internal Shared validation for the proxy and framework routing. */
final class ProxyTarget
{
    /** Check the raw path before a framework decodes its segments. */
    public static function checkPath(string $path): void
    {
        if (preg_match('/%(?![a-fA-F0-9]{2})/', $path) !== 0) {
            throw new \InvalidArgumentException('Malformed proxy path');
        }
        for ($i = 0;$i < 3;++$i) {
            if (!mb_check_encoding($path, 'UTF-8') || preg_match('~[\x00-\x1f\x7f]|(?:^|/)\.{1,2}(?:/|;|$)~', str_replace('\\', '/', $path)) !== 0) {
                throw new \InvalidArgumentException('Invalid proxy path');
            }
            $path = rawurldecode($path);
        }
    }
}
