<?php

declare(strict_types=1);
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\{ClientRegistration,GrantType,Scope,Secret,User};
use Udibo\OAuth2\Bff\MemorySessionStore;
use Udibo\OAuth2\Client\{ClientHttp,DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{BffSessionFixture,ManualClock,MemoryAuthorizationServer};

require_once __DIR__ . '/../vendor/autoload.php';

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable('2026-01-01T12:00:00Z'));
$redirect = 'https://app.example/callback';
$app = new ClientRegistration('reports', [GrantType::AuthorizationCode,GrantType::RefreshToken], [$redirect]);
$fixture = new MemoryAuthorizationServer(
    $factory,
    $clock,
    issuer: 'https://issuer.example',
    users: [[new User('42', 'alice'),new Secret(bin2hex(random_bytes(24)))]],
    clients: [[$app]],
    scopes: new Scope('read'),
);
$http = new ClientHttp($fixture->transport, $factory, $factory);
$client = new DirectClient($http, $clock, new MemoryAuthRequestStorage($clock), $fixture->transport->issuer, 'reports', $redirect);
$login = $client->login(new Scope('read'));
$approved = $fixture->authorize($login->url);
$tokens = $client->callback($approved->getHeaderLine('Location'));

$store = new MemorySessionStore($clock, maxAgeSeconds: 60);
$browser = new BffSessionFixture($store, $clock, $tokens);
assert($store->read($browser->cookie()->expose()) !== null);
$clock->advance(61);
assert($store->read($browser->cookie()->expose()) === null);
