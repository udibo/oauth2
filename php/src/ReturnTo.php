<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Same-origin navigation for browser login and authorization continuations. */
final class ReturnTo
{
    /** Default limit in UTF-16 code units, matching browser string length. */
    public const int DEFAULT_MAX_LENGTH = 2048;

    /** Return the original path or the application's trusted fallback. */
    public static function safe(#[\SensitiveParameter] ?string $value, string $fallback = '/', int $maxLength = self::DEFAULT_MAX_LENGTH): string
    {
        if ($value === null || !str_starts_with($value, '/') || str_starts_with($value, '//') || str_starts_with($value, '/\\')
            || preg_match('/[\x00-\x1f\x7f]/', $value) !== 0 || !mb_check_encoding($value, 'UTF-8')
            || strlen(mb_convert_encoding($value, 'UTF-16LE', 'UTF-8')) / 2 > $maxLength
            || str_starts_with(self::path($value), '//')) {
            return $fallback;
        }
        return $value;
    }

    /** Resume a pending authorization request directly or send the browser to the login route. */
    public static function loginContinuation(
        #[\SensitiveParameter]
        ?string $returnTo,
        ?string $authorizeEndpoint = null,
        string $loginPath = '/auth/login',
        string $defaultReturnTo = '/',
        int $maxReturnToLength = self::DEFAULT_MAX_LENGTH,
    ): string {
        $safe = self::safe($returnTo, $defaultReturnTo, $maxReturnToLength);
        if ($authorizeEndpoint !== null && $authorizeEndpoint !== '') {
            $path = parse_url($authorizeEndpoint, PHP_URL_PATH);
            if ($path === false) {
                throw new \InvalidArgumentException('Invalid authorization endpoint');
            }
            $path ??= '/';
            if (self::path($safe) === self::path(str_starts_with($path, '/') ? $path : '/' . $path)) {
                return $safe;
            }
        }
        $encoded = strtr(rawurlencode($safe), ['%21' => '!', '%27' => "'", '%28' => '(', '%29' => ')', '%2A' => '*']);
        return $loginPath . '?return_to=' . $encoded;
    }

    /** Resolve HTTP path separators and URL-standard dot segments without decoding path data. */
    private static function path(#[\SensitiveParameter] string $value): string
    {
        $path = substr($value, 0, strcspn($value, '?#'));
        $segments = explode('/', substr(str_replace('\\', '/', $path), 1));
        $result = [];
        foreach ($segments as $i => $segment) {
            $dots = str_ireplace('%2e', '.', $segment);
            if ($dots === '..') {
                array_pop($result);
            }
            if ($dots === '..' || $dots === '.') {
                if ($i === array_key_last($segments)) {
                    $result[] = '';
                }
            } else {
                $result[] = $segment;
            }
        }
        return preg_replace_callback(
            '/[\x00-\x20\x7f-\xff"<>^`{}]/',
            static fn(array $byte): string => rawurlencode($byte[0]),
            '/' . implode('/', $result),
        ) ?? throw new \LogicException('Cannot encode path');
    }
}
