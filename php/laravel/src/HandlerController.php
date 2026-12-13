<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Laravel;

use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Psr\Http\Server\RequestHandlerInterface;
use Symfony\Component\HttpFoundation\Response;
use Udibo\OAuth2\Bridge\HttpFoundationBridge;

/** @internal Resolve the route's fixed binding separately for each request. */
final readonly class HandlerController
{
    /** Route parameters cannot override the configured service identifier. */
    public function __invoke(#[\SensitiveParameter] Request $request, Container $container, HttpFoundationBridge $bridge): Response
    {
        $route = $request->route();
        $binding = $route instanceof Route ? $route->getAction('udibo_handler') : null;
        if (!is_string($binding) || $binding === '') {
            throw new \LogicException('Register OAuth endpoints through OAuth2Routes');
        }
        $handler = $container->make($binding);
        if (!$handler instanceof RequestHandlerInterface) {
            throw new \LogicException('The route binding must resolve to a PSR-15 request handler');
        }
        return $bridge->handle($request, $handler);
    }
}
