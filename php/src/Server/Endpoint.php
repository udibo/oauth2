<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

/** Default paths relative to the issuer. Use individual handlers to mount custom routes. */
enum Endpoint: string
{
    /** Browser authorization request. */
    case Authorization = '/authorize';
    /** Grant exchange. */
    case Token = '/token';
    /** RFC 7009 revocation. */
    case Revocation = '/revoke';
    /** RFC 7662 introspection. */
    case Introspection = '/introspect';
    /** RFC 8628 device authorization. */
    case DeviceAuthorization = '/device_authorization';
    /** Public verification keys. */
    case Jwks = '/jwks';
    /** OpenID profile. */
    case UserInfo = '/userinfo';
    /** OpenID logout. */
    case EndSession = '/end_session';
    /** OAuth authorization metadata. */
    case Metadata = '/.well-known/oauth-authorization-server';
    /** OpenID discovery. */
    case OidcMetadata = '/.well-known/openid-configuration';

    /** @return list<string> HTTP methods accepted at this endpoint. */
    public function methods(): array
    {
        return match ($this) {
            self::Authorization,self::UserInfo,self::EndSession => ['GET','POST'],
            self::Jwks,self::Metadata,self::OidcMetadata => ['GET'],
            default => ['POST'],
        };
    }
}
