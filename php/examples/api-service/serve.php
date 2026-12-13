<?php

declare(strict_types=1);

use Nyholm\Psr7\Response;
use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{BasicAuth,Scope,Secret};
use Udibo\OAuth2\Resource\{IntrospectionTokenReader,ResourceServer,TokenProjection};

require __DIR__ . '/../web.php';

$endpoint = getenv('INTROSPECTION_ENDPOINT') ?: 'http://127.0.0.1:9000/introspect';
$reader = new IntrospectionTokenReader(
    exampleTransport($factory),
    $endpoint,
    new BasicAuth('dev-client', new Secret('dev-secret')),
    TokenProjection::standard(),
);
$handler = new class implements RequestHandlerInterface {
    public function handle(#[SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        return new Response(200, ['Content-Type' => 'application/json'], '{"authorized":true}');
    }
};
$routes = [
    '/api/private' => new ResourceServer($reader, $clock, $factory, $factory),
    '/api/write' => new ResourceServer($reader, $clock, $factory, $factory, requiredScope: new Scope('write')),
    '/api/admin' => new ResourceServer($reader, $clock, $factory, $factory, requiredScope: new Scope('admin')),
];
serveExample('127.0.0.1', 8081, static function (#[SensitiveParameter] ServerRequestInterface $request) use ($routes, $handler): ResponseInterface {
    $path = $request->getUri()->getPath();
    if ($request->getMethod() !== 'GET') {
        return new Response(405, ['Allow' => 'GET']);
    }
    if ($path === '/api/public') {
        return new Response(200, ['Content-Type' => 'application/json'], '{"public":true}');
    }
    return isset($routes[$path]) ? $routes[$path]->process($request, $handler) : new Response(404);
});
