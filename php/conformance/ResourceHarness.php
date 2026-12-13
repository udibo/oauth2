<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response};
use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};
use Udibo\OAuth2\Store\{MemoryClientService,MemoryTokenStore,MemoryUserService};
use Udibo\OAuth2\Testing\ManualClock;

/** Serve the shared resource fixture with production PSR-15 middleware. */
final class ResourceHarness implements RequestHandlerInterface
{
    public static function serve(ServerRequestInterface $request, stdClass $state): ResponseInterface
    {
        $clock = new ManualClock(new DateTimeImmutable('@' . $state->now));
        $users = new MemoryUserService();
        $tokens = new MemoryTokenStore(new MemoryClientService($users), $users, $clock);
        $factory = new Psr17Factory();
        return (new ResourceServer($tokens, $clock, $factory, $factory))->process($request, new self());
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $token = $request->getAttribute(AuthenticatedContext::class)->token;
        $claims = ['client_id' => $token->client->registration()->id,'sub' => $token->user?->id(),'scope' => $token->scope];
        return new Response(200, ['Content-Type' => 'application/json'], json_encode(array_filter($claims, static fn($field) => $field !== null), JSON_THROW_ON_ERROR));
    }
}
