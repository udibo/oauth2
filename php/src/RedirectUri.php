<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Redirect matching with literal loopback hosts and optional PSL-checked wildcard labels. */
final class RedirectUri
{
    private const string LOOPBACK = '~^(https?://(?:127\.0\.0\.1|\[::1\]))(?::([1-9][0-9]{0,4}))?([/?].*|)$~D';

    /** Does a registration request wildcard matching? */
    public static function isPattern(string $uri): bool
    {
        return str_contains($uri, '*');
    }

    /**
     * Validate the wildcard registration. Literal URIs use exact comparison.
     * @param null|callable(string):bool $isPublicSuffix Use PublicSuffixList for the bundled rules.
     */
    public static function checkPattern(string $pattern, ?callable $isPublicSuffix = null): ?RedirectUriPatternViolation
    {
        if (!self::isPattern($pattern)) {
            return null;
        }
        $url = parse_url($pattern);
        if (!isset($url['host'], $url['scheme']) || preg_match('/[\x00-\x20\x7f\\\\]/', $pattern) !== 0) {
            return new RedirectUriPatternViolation(RedirectUriPatternRule::Syntax, 'Register an absolute callback URL.');
        }
        if (strtolower($url['scheme']) !== 'https') {
            return new RedirectUriPatternViolation(RedirectUriPatternRule::Scheme, 'Use HTTPS for wildcard redirects.');
        }
        if (substr_count($pattern, '*') !== 1) {
            return new RedirectUriPatternViolation(RedirectUriPatternRule::WildcardCount, 'Use exactly one wildcard.');
        }
        $host = strtolower($url['host']);
        if (str_ends_with($host, '.')) {
            $host = substr($host, 0, -1);
        }
        $left = explode('.', $host, 2)[0];
        if (!self::validLabels(str_replace('*', 'a', $host)) || (self::isPattern($left) && str_starts_with($left, 'xn--'))) {
            return new RedirectUriPatternViolation(RedirectUriPatternRule::Syntax, 'Check host labels and punycode.');
        }
        if (!self::isPattern($left)) {
            return new RedirectUriPatternViolation(RedirectUriPatternRule::WildcardPlacement, 'Place the wildcard in the leftmost host label.');
        }
        $parent = substr($host, strlen($left) + 1);
        if ($isPublicSuffix === null || !str_contains($parent, '.') || $isPublicSuffix($parent) !== false
            || $isPublicSuffix('udibo-public-suffix-probe.' . $parent) !== false) {
            return new RedirectUriPatternViolation(RedirectUriPatternRule::ParentDomain, 'Provide a suffix checker and use a parent domain under your control.');
        }
        return null;
    }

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
            if (!self::isPattern($entry) || self::checkPattern($entry, $isPublicSuffix) !== null) {
                continue;
            }
            $registration = parse_url($entry);
            $requested = parse_url($uri);
            if (!is_array($registration) || !is_array($requested) || strtolower($requested['scheme'] ?? '') !== 'https'
                || ($registration['port'] ?? 443) !== ($requested['port'] ?? 443)
                || ($registration['user'] ?? '') !== ($requested['user'] ?? '')
                || ($registration['pass'] ?? '') !== ($requested['pass'] ?? '')
                || ($registration['path'] ?? '/') !== ($requested['path'] ?? '/')
                || ($registration['query'] ?? '') !== ($requested['query'] ?? '')
                || ($registration['fragment'] ?? '') !== ($requested['fragment'] ?? '')) {
                continue;
            }
            $pattern = rtrim(strtolower($registration['host'] ?? ''), '.');
            [$before, $after] = explode('*', $pattern, 2);
            $candidate = strtolower($host);
            if (strlen($candidate) > strlen($before) + strlen($after) && str_starts_with($candidate, $before) && str_ends_with($candidate, $after)
                && !str_contains(substr($candidate, strlen($before), -strlen($after)), '.')) {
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
