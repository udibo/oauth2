<?php

declare(strict_types=1);

use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Udibo\OAuth2\{ClientRegistration,GrantType,Scope,Secret,User};
use Udibo\OAuth2\Bff\{Bff,EncryptedCookieAuthRequestStorage,MemorySessionStore};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Testing\MemoryAuthorizationServer;

require __DIR__ . '/../web.php';

$origin = 'http://127.0.0.1:8080';
$web = new ClientRegistration('reports', [GrantType::AuthorizationCode], [$origin . '/auth/callback']);
$fixture = new MemoryAuthorizationServer(
    $factory,
    $clock,
    $origin,
    users: [[new User('42', 'alice'),Secret::randomToken()]],
    clients: [[$web]],
    scopes: new Scope('reports:read'),
);
$backend = new Bff(
    $origin,
    $origin,
    'reports',
    new ClientHttp($fixture->transport, $factory, $factory),
    $clock,
    $factory,
    $factory,
    new EncryptedCookieAuthRequestStorage(new Secret(random_bytes(32)), 'local-example', $clock),
    new MemorySessionStore($clock),
    scope: new Scope('reports:read'),
    secure: false,
    resolveUser: static fn() => (object) ['name' => 'Alice (test account)'],
);
serveExample('127.0.0.1', 8080, static function (#[SensitiveParameter] ServerRequestInterface $request) use ($backend, $fixture, $origin): ResponseInterface {
    $uri = $request->getUri();
    if ($request->getMethod() === 'GET' && $uri->getPath() === '/oauth2/authorize') {
        // Only the fixture simulates login and consent. Never mount it in a deployed app.
        return $fixture->authorize(new Secret($origin . '/oauth2/authorize?' . $uri->getQuery()));
    }
    if (str_starts_with($uri->getPath(), '/oauth2/') || str_starts_with($uri->getPath(), '/.well-known/')) {
        return $fixture->server->handle($request);
    }
    return browserPage($request, $backend, 'This development fixture automatically approves Alice.');
});
