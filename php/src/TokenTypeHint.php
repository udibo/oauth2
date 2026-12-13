<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Recognized revocation and introspection hints. */
enum TokenTypeHint: string
{
    /** Access credential. */
    case AccessToken = 'access_token';
    /** Refresh credential. */
    case RefreshToken = 'refresh_token';

    /** Preserve extensions without letting them shadow a recognized hint. */
    public static function parse(string $value): self|ExtensionTokenTypeHint
    {
        return self::tryFrom($value) ?? new ExtensionTokenTypeHint($value);
    }
}
