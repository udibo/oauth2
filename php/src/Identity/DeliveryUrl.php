<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Build a link from the configured application origin. */
final class DeliveryUrl
{
    /** Use a trusted absolute HTTP(S) base, independent of inbound Host headers. */
    public static function forPurpose(string $baseUrl, TokenPurpose $purpose, #[\SensitiveParameter] Secret $token, ?string $binding = null): Secret
    {
        $url = parse_url($baseUrl);
        if ($url === false || !isset($url['host'],$url['scheme']) || !in_array($url['scheme'], ['https','http'], true) || isset($url['user']) || str_contains($baseUrl, '\\') || filter_var($baseUrl, FILTER_VALIDATE_URL) === false) {
            throw new \InvalidArgumentException('Invalid delivery URL');
        }
        $origin = $url['scheme'] . '://' . $url['host'] . (isset($url['port']) ? ':' . $url['port'] : '');
        $path = match ($purpose) {
            TokenPurpose::PasswordReset => '/reset-password',
            TokenPurpose::AccountUnlock => '/unlock-account',
            TokenPurpose::EmailVerification => '/verify-email',
            TokenPurpose::SignIn => '/signin-link',
        };
        return new Secret($origin . $path . '?token=' . urlencode($token->expose()) . ($binding === null ? "" : "&binding=" . urlencode($binding)));
    }
}
