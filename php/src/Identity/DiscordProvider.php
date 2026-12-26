<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Client\ClientHttp;

/** Discord's OAuth connector and profile mapping. */
final class DiscordProvider
{
    /** @param list<string> $scopes Discord permissions, including email when needed. */
    public static function create(string $clientId, #[\SensitiveParameter] Secret $clientSecret, ClientHttp $http, array $scopes = ['identify','email']): OAuth2Provider
    {
        return new OAuth2Provider('discord', 'Discord', 'https://discord.com/api/oauth2/authorize', 'https://discord.com/api/oauth2/token', $clientId, $clientSecret, self::profile(...), $http, $scopes, 'https://discord.com/api/users/@me', issuer: 'https://discord.com', authorizationResponseIssParameterSupported: true, usesPkce: true);
    }
    private static function profile(\stdClass $row): OAuth2ProfileMapping
    {
        $id = is_string($row->id ?? null) ? $row->id : '';
        $avatar = $row->avatar ?? null;
        $picture = null;
        if (preg_match('/^[0-9]+$/D', $id) === 1 && is_string($avatar) && preg_match('/^(a_)?[0-9a-f]{1,64}$/D', $avatar) === 1) {
            $picture = 'https://cdn.discordapp.com/avatars/' . $id . '/' . $avatar . (str_starts_with($avatar, 'a_') ? '.gif' : '.png');
        }
        $name = is_string($row->global_name ?? null) && $row->global_name !== '' ? $row->global_name : (is_string($row->username ?? null) ? $row->username : null);
        return new OAuth2ProfileMapping($id, ($row->verified ?? null) === true, is_string($row->email ?? null) ? $row->email : null, $name, picture: $picture);
    }
}
