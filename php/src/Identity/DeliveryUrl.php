<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\{ReturnTo,Secret,Text};

/** Build a link from the configured application origin. */
final class DeliveryUrl
{
    /** Use a trusted absolute HTTP(S) base, independent of inbound Host headers. */
    public static function forPurpose(string $baseUrl, TokenPurpose $purpose, #[\SensitiveParameter] Secret $token, ?string $binding = null): Secret
    {
        $path = match ($purpose) {
            TokenPurpose::PasswordReset => '/reset-password',
            TokenPurpose::AccountUnlock => '/unlock-account',
            TokenPurpose::EmailVerification => '/verify-email',
            TokenPurpose::SignIn => '/signin-link',
        };
        $link = self::buildTokenUrl($baseUrl, $path, $token);
        return $binding === null ? $link : new Secret($link->expose() . '&binding=' . urlencode($binding));
    }

    /** Add a token to a same-origin application path. Retain other query fields in their original order. */
    public static function buildTokenUrl(string $baseUrl, string $path, #[\SensitiveParameter] Secret $token, string $param = 'token'): Secret
    {
        $url = parse_url($baseUrl);
        if ($url === false || !isset($url['host'],$url['scheme']) || !in_array($url['scheme'], ['https','http'], true) || isset($url['user']) || str_contains($baseUrl, '\\') || filter_var($baseUrl, FILTER_VALIDATE_URL) === false) {
            throw new \InvalidArgumentException('Invalid delivery URL');
        }
        $origin = $url['scheme'] . '://' . $url['host'] . (isset($url['port']) ? ':' . $url['port'] : '');
        if (!str_starts_with($path, '/')) {
            if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $path) !== 0) {
                throw new \InvalidArgumentException('Use a relative delivery path');
            }
            $basePath = $url['path'] ?? '/';
            $path = substr($basePath, 0, (int) strrpos($basePath, '/') + 1) . $path;
        }
        if ($token->expose() === '' || $param === '' || ReturnTo::safe($path, '') === '' || str_contains($path, '\\') || !mb_check_encoding($param, 'UTF-8')) {
            throw new \InvalidArgumentException('Expected an application path, parameter name and nonempty token');
        }
        $parts = explode('#', $path, 2);
        $target = $parts[0];
        $fragment = $parts[1] ?? null;
        [$route, $query] = explode('?', $target, 2) + [1 => ''];
        $encoded = [];
        $added = false;
        foreach (Text::form($query) as [$key,$value]) {
            if ($key === $param) {
                if ($added) {
                    continue;
                }
                $value = $token->expose();
                $added = true;
            }
            $encoded[] = urlencode($key) . '=' . urlencode($value);
        }
        if (!$added) {
            $encoded[] = urlencode($param) . '=' . urlencode($token->expose());
        }
        return new Secret($origin . $route . '?' . implode('&', $encoded) . ($fragment === null ? '' : '#' . $fragment));
    }
}
