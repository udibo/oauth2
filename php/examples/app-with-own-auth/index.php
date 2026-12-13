<?php

declare(strict_types=1);

use Nyholm\Psr7\ServerRequest;
use Udibo\OAuth2\{Scope,Secret};
use Udibo\OAuth2\Resource\ResourceServer;

require __DIR__ . '/../authorization-server.php';

$issued = json_decode((string) $response->getBody(), flags: JSON_THROW_ON_ERROR);
$accessToken = new Secret($issued->access_token);
unset($issued);
$api = new ResourceServer($tokens, $clock, $factory, $factory, requiredScope: new Scope('reports:read'));
$request = new ServerRequest('GET', 'https://api.example/reports', ['Authorization' => 'Bearer ' . $accessToken->expose()]);
$context = $api->authenticate($request);
assert($context->token->client->registration()->id === 'reports');
assert($context->token->user === null);
