<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Udibo\OAuth2\Client\{ClientHttp,DiscoveryCacheInterface};
use Udibo\OAuth2\Secret;

/** Google's OpenID Connect provider configuration. */
final class GoogleProvider
{
    /**
     * Configure a Google web client. Keep conditional azp validation unless intentionally allowing cross-client sign-in.
     * @param list<string> $scopes Requested Google permissions.
     */
    public static function create(string $clientId, #[\SensitiveParameter] Secret $clientSecret, ClientHttp $http, ClockInterface $clock, array $scopes = ['openid','email','profile'], AzpPolicy $azp = AzpPolicy::Conditional, int $clockToleranceSeconds = 120, ?DiscoveryCacheInterface $discoveryCache = null, ?CacheInterface $jwksCache = null): OidcProvider
    {
        return new OidcProvider('https://accounts.google.com', $clientId, $http, $clock, $clientSecret, 'google', 'Google', $scopes, $azp, $clockToleranceSeconds, $discoveryCache, $jwksCache);
    }
}
