<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\{Scope,Secret};
use Udibo\OAuth2\Client\{ClientHttp,DirectClient,PermissionClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant,ManualClock};

require_once __DIR__ . '/../../vendor/autoload.php';

$clock = new ManualClock(new DateTimeImmutable('2026-01-01T00:00:00Z'));
$factory = new Psr17Factory();
$issuer = 'https://example.udibo.com';
$redirect = 'https://app.example/auth/callback';
$secret = new Secret(bin2hex(random_bytes(32)));
$tenant = new FakeTenant($issuer, $factory, $clock);
$tenant->addApplication('reports', [$redirect], $secret);
$tenant->addUser('42', 'alice', ['reports:read']);
$tenant->signInAs('42');
$http = new ClientHttp($tenant, $factory, $factory);
$pending = new MemoryAuthRequestStorage($clock);

$client = new DirectClient($http, $clock, $pending, $issuer, 'reports', $redirect, clientSecret: $secret);
$login = $client->login(new Scope('openid'));
$response = $tenant->sendRequest($factory->createRequest('GET', $login->url->expose()));
$tokens = $client->callback($response->getHeaderLine('Location'));
assert($tokens->idToken !== null);

$permissions = new PermissionClient($http, $issuer . '/api/check');
$decision = $permissions->checkPermissions($tokens->accessToken, 'reports:read');
assert($decision->allowed('reports:read'));
$denied = $permissions->checkPermissions($tokens->accessToken, 'reports:write');
assert(!$denied->allowed('reports:write'));
