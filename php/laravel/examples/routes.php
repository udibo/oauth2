<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;
use Udibo\OAuth2\Laravel\OAuth2Routes;
use Udibo\OAuth2\Resource\AuthenticatedContext;

// Supply the handler binding for a dedicated issuer or BFF host.
return static function (Router $router, OAuth2Routes $routes, string $handler): void {
    $router->get('/api/me', static function (Request $request): Response {
        $context = $request->attributes->get(AuthenticatedContext::class);
        $user = $context->token->user;
        return $user === null ? new Response('', 403) : new Response($user->id(), 200, ['Cache-Control' => 'no-store']);
    })->middleware('oauth2.resource');

    $routes->mount(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], '/{path?}', $handler)
        ->where('path', '.*');
};
