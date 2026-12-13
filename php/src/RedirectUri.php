<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Redirect matching with literal loopback hosts and optional PSL-checked wildcard labels. */
final class RedirectUri
{
    private const string LOOPBACK = '~^(https?://(?:127\.0\.0\.1|\[::1\]))(?::([1-9][0-9]{0,4}))?([/?].*|)$~D';

    /**
     * Return the registered entry that authorizes this exact request, or null.
     * @param list<string> $registered
     * @param null|callable(string):bool $isPublicSuffix
     */
    public static function match(array $registered, string $uri, ?callable $isPublicSuffix = null): ?string
    {
        if (str_contains($uri, '*') || preg_match('/[\x00-\x20\x7f#]/', $uri) !== 0) {
            return null;
        }
        $host = parse_url($uri, PHP_URL_HOST);
        if (is_string($host) && str_contains(strtolower($host), 'xn--') && !self::validLabels($host)) {
            return null;
        }
        if (in_array($uri, $registered, true)) {
            return $uri;
        }
        if (preg_match(self::LOOPBACK, $uri, $request) === 1 && (int) $request[2] <= 65535) {
            foreach ($registered as $entry) {
                if (preg_match(self::LOOPBACK, $entry, $fixed) === 1 && $fixed[1] === $request[1] && $fixed[3] === $request[3]) {
                    return $entry;
                }
            }
        }
        if ($isPublicSuffix === null || !is_string($host) || !self::validLabels($host)) {
            return null;
        }
        foreach ($registered as $entry) {
            if (substr_count($entry, '*') !== 1 || preg_match('~^https://([a-z0-9-]*)\*([a-z0-9-]*)\.([a-z0-9.-]+)(?::[0-9]+)?(?:[/?].*)?$~iD', $entry, $pattern) !== 1) {
                continue;
            }
            $parent = strtolower($pattern[3]);
            if (str_starts_with(strtolower($pattern[1]), 'xn--') || !str_contains($parent, '.') || !self::validLabels($parent)
                || $isPublicSuffix($parent) || $isPublicSuffix('udibo-public-suffix-probe.' . $parent)) {
                continue;
            }
            [$before, $after] = explode('*', $entry, 2);
            if (strlen($uri) > strlen($before) + strlen($after) && str_starts_with($uri, $before) && str_ends_with($uri, $after)
                && preg_match('/^[a-zA-Z0-9-]+$/D', substr($uri, strlen($before), -strlen($after))) === 1) {
                return $entry;
            }
        }
        return null;
    }

    private static function validLabels(string $host): bool
    {
        return !str_ends_with($host, '.') && idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46) === strtolower($host);
    }
}
