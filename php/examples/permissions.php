<?php

declare(strict_types=1);

use Udibo\OAuth2\Client\{CheckResource, ClientHttp, PermissionClient};
use Udibo\OAuth2\Secret;

/** Use the check URL for your Udibo application and its signed-in user's access token. */
function canEditProject(ClientHttp $http, string $checkUrl, #[SensitiveParameter] Secret $accessToken, string $projectId): bool
{
    $client = new PermissionClient($http, $checkUrl);
    return $client->checkPermissions($accessToken, 'projects:edit', new CheckResource('project', $projectId))
        ->allowed('projects:edit');
}
