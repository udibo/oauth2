<?php

declare(strict_types=1);

use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Udibo\OAuth2\{ClientRegistration,GrantType,Scope,Secret,User};
use Udibo\OAuth2\Bff\{Bff,EncryptedCookieAuthRequestStorage,MemorySessionStore};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Testing\MemoryAuthorizationServer;
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};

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
$resources = new ResourceServer($fixture->tokens, $clock, $factory, $factory);
$reports = $backend->protect($resources, new Scope('reports:read'));
serveExample('127.0.0.1', 8080, static function (#[SensitiveParameter] ServerRequestInterface $request) use ($backend, $fixture, $origin, $reports): ResponseInterface {
    $uri = $request->getUri();
    if ($request->getMethod() === 'GET' && $uri->getPath() === '/api/reports') {
        return $reports->process($request, new class implements \Psr\Http\Server\RequestHandlerInterface {
            public function handle(#[SensitiveParameter] ServerRequestInterface $request): ResponseInterface
            {
                $context = $request->getAttribute(AuthenticatedContext::class);
                return new \Nyholm\Psr7\Response(
                    200,
                    ['Content-Type' => 'application/json','Cache-Control' => 'private, no-store'],
                    json_encode(['user' => $context->token->user->id()], JSON_THROW_ON_ERROR),
                );
            }
        });
    }
    if ($request->getMethod() === 'GET' && $uri->getPath() === '/oauth2/authorize') {
        // Only the fixture simulates login and consent. Never mount it in a deployed app.
        return $fixture->authorize(new Secret($origin . '/oauth2/authorize?' . $uri->getQuery()));
    }
    if (str_starts_with($uri->getPath(), '/oauth2/') || str_starts_with($uri->getPath(), '/.well-known/')) {
        return $fixture->server->handle($request);
    }
    return browserPage($request, $backend, 'This development fixture automatically approves Alice.');
});
