<?php

declare(strict_types=1);

use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Udibo\OAuth2\Bff\{Bff,BffPaths,EncryptedCookieAuthRequestStorage,MemorySessionStore};
use Udibo\OAuth2\{Scope,Secret};

require __DIR__ . '/../web.php';

// The dev provider registers http://localhost:8000/callback for the public client.
$backend = new Bff(
    'http://localhost:8000',
    'http://127.0.0.1:9000',
    'dev-public-client',
    exampleTransport($factory),
    $clock,
    $factory,
    $factory,
    new EncryptedCookieAuthRequestStorage(new Secret(random_bytes(32)), 'external-example', $clock),
    new MemorySessionStore($clock),
    scope: new Scope('openid profile'),
    secure: false,
    paths: new BffPaths(callback: '/callback'),
    resolveUser: static fn(#[SensitiveParameter] $tokens, ?stdClass $claims) => (object) ['name' => $claims->name ?? 'Signed in'],
);
serveExample('localhost', 8000, static function (#[SensitiveParameter] ServerRequestInterface $request) use ($backend): ResponseInterface {
    return browserPage($request, $backend, 'Sign in at the separate local identity provider.');
});
