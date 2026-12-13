<?php

declare(strict_types=1);

use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use Psr\Http\Server\{MiddlewareInterface,RequestHandlerInterface};

// Pass the configured IdentityRoutes and the authorization server as fallback.
// Bind the result to the handler service name used in routes.php.
return static function (MiddlewareInterface $identity, RequestHandlerInterface $server): RequestHandlerInterface {
    return new readonly class ($identity, $server) implements RequestHandlerInterface {
        public function __construct(private MiddlewareInterface $identity, private RequestHandlerInterface $server) {}

        public function handle(#[\SensitiveParameter] ServerRequestInterface $request): ResponseInterface
        {
            return $this->identity->process($request, $this->server);
        }
    };
};
