<?php

declare(strict_types=1);

use Nyholm\Psr7\Response;
use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\Resource\AuthenticatedContext;

/** Serve the shared resource fixture with production PSR-15 middleware. */
final class ResourceHarness implements RequestHandlerInterface
{
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $token = $request->getAttribute(AuthenticatedContext::class)->token;
        $claims = ['client_id' => $token->client->registration()->id,'sub' => $token->user?->id(),'scope' => $token->scope];
        return new Response(200, ['Content-Type' => 'application/json'], json_encode($claims, JSON_THROW_ON_ERROR));
    }
}
