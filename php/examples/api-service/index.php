<?php

declare(strict_types=1);

use Nyholm\Psr7\{Response,ServerRequest};
use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\Resource\AuthenticatedContext;

require __DIR__ . '/../resource.php';

$reports = new class implements RequestHandlerInterface {
    public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
    {
        $context = $request->getAttribute(AuthenticatedContext::class);
        return new Response(200, ['Cache-Control' => 'private, no-store'], $context->token->client->registration()->id);
    }
};
$reply = $server->process($request, $reports);
assert($reply->getStatusCode() === 200);
assert((string) $reply->getBody() === 'reports');
$challenge = $server->process(new ServerRequest('GET', 'https://api.example/reports'), $reports);
assert($challenge->getStatusCode() === 401);
assert(str_starts_with($challenge->getHeaderLine('WWW-Authenticate'), 'Bearer '));
