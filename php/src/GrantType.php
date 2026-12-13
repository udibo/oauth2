<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Known OAuth grants with an explicit extension parser. */
enum GrantType: string
{
    /** Redeem an authorization code. */
    case AuthorizationCode = 'authorization_code';
    /** Poll a device authorization. */
    case DeviceCode = 'urn:ietf:params:oauth:grant-type:device_code';
    /** Rotate a refresh token. */
    case RefreshToken = 'refresh_token';
    /** Authenticate a service. */
    case ClientCredentials = 'client_credentials';
    /** Legacy resource-owner password grant. */
    case Password = 'password';
    /** Exchange an existing token. */
    case TokenExchange = 'urn:ietf:params:oauth:grant-type:token-exchange';

    /** Resolve known spellings before accepting extensions. */
    public static function parse(string $value): self|ExtensionGrant
    {
        return self::tryFrom($value) ?? new ExtensionGrant($value);
    }
}
