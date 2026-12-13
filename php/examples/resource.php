<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,ServerRequest};
use Udibo\OAuth2\{ClientRegistration,Scope,Secret,Token};
use Udibo\OAuth2\Resource\ResourceServer;
use Udibo\OAuth2\Store\{MemoryClientService,MemoryTokenStore,MemoryUserService};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../vendor/autoload.php';

// Create a fixture credential in the service that issues it.
$clock = new ManualClock(new DateTimeImmutable('2026-01-01T00:00:00Z'));
$users = new MemoryUserService();
$clients = new MemoryClientService($users);
$client = new ClientRegistration('reports');
$clients->add($client);
$tokens = new MemoryTokenStore($clients, $users, $clock);
$tokens->save(new Token(new Secret('fixture-only'), $client, accessTokenExpiresAt: $clock->now()->modify('+1 minute'), scope: new Scope('reports:read')));

// The API needs only the reader, clock and PSR factories.
$factory = new Psr17Factory();
$server = new ResourceServer($tokens, $clock, $factory, $factory, requiredScope: new Scope('reports:read'));
$request = new ServerRequest('GET', 'https://api.example/reports', ['Authorization' => 'Bearer fixture-only']);
$context = $server->authenticate($request);
assert($context->token->client->registration()->id === 'reports');
