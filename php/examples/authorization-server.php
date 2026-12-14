<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,ServerRequest};
use Udibo\OAuth2\{ClientRegistration,GrantType,Scope,Secret};
use Udibo\OAuth2\Server\{AuthorizationServer,ServerServices};
use Udibo\OAuth2\Store\{MemoryClientService,MemoryTokenStore,MemoryUserService};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../vendor/autoload.php';

// This single-process example uses a fresh secret and a fixed test clock.
$clock = new ManualClock(new DateTimeImmutable('2026-01-01T00:00:00Z'));
$users = new MemoryUserService();
$clients = new MemoryClientService($users);
$credential = new Secret(bin2hex(random_bytes(32)));
$clients->add(new ClientRegistration('reports', [GrantType::ClientCredentials]), $credential);
$tokens = new MemoryTokenStore($clients, $users, $clock);
$services = new ServerServices(
    'https://issuer.example',
    $clients,
    $tokens,
    $clock,
    clientCredentials: true,
    scopes: new Scope('reports:read'),
);
$factory = new Psr17Factory();
$server = new AuthorizationServer($services, $factory, $factory);

$request = new ServerRequest(
    'POST',
    'https://issuer.example/token',
    ['Content-Type' => 'application/x-www-form-urlencoded'],
    http_build_query(['grant_type' => 'client_credentials','client_id' => 'reports',
        'client_secret' => $credential->expose(),'scope' => 'reports:read']),
);
$response = $server->handle($request);
assert($response->getStatusCode() === 200);
assert(json_decode((string) $response->getBody(), flags: JSON_THROW_ON_ERROR)->scope === 'reports:read');
