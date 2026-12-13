<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** @internal Read the first well-formed pair using the shared browser cookie grammar. */
final class CookieHeader
{
    public static function read(#[\SensitiveParameter] string $header, string $name): ?string
    {
        foreach (explode(';', $header) as $pair) {
            $parts = explode('=', $pair, 2);
            if (count($parts) !== 2 || trim($parts[0], " \t") !== $name) {
                continue;
            }
            $value = trim($parts[1], " \t");
            if (strlen($value) >= 2 && $value[0] === '"' && str_ends_with($value, '"')) {
                $value = substr($value, 1, -1);
            }
            if (preg_match('/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/D', $value) !== 1) {
                continue;
            }
            return preg_replace_callback('/(?:%[a-f0-9]{2})+/i', static function (array $match): string {
                $bytes = rawurldecode($match[0]);
                return mb_check_encoding($bytes, 'UTF-8') ? $bytes : $match[0];
            }, $value);
        }
        return null;
    }
}
