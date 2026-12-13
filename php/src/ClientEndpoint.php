<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** PSR-15 error boundary for endpoints that authenticate an OAuth client. */
final readonly class ClientEndpoint implements RequestHandlerInterface
{
    /** Wrap a token, revocation, introspection or device authorization handler. */
    public function __construct(
        private RequestHandlerInterface $handler,
        private ResponseFactoryInterface $responses,
        private StreamFactoryInterface $streams,
        private string $realm = 'Service',
    ) {}

    /** Handle one request, converting only the outer throwable to an OAuth error. */
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        try {
            return $this->handler->handle($request);
        } catch (\Throwable $error) {
            return OAuth2Error::atBoundary($error)->toOAuthResponse(
                $this->responses,
                $this->streams,
                $request->hasHeader('Authorization'),
                $this->realm,
            );
        }
    }
}
