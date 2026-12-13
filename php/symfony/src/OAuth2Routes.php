<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Symfony\Component\Routing\{Route,RouteCollection};

/** Register PSR-15 endpoints with Symfony's route collection. */
final class OAuth2Routes
{
    /** @internal Service name shared by the bundle and route collection. */
    public static function controller(string $handler): string
    {
        if (preg_match('/^[a-zA-Z][a-zA-Z0-9_.-]*$/D', $handler) !== 1) {
            throw new \InvalidArgumentException('Expected a named OAuth handler');
        }
        return 'udibo_oauth2.controller.' . $handler;
    }

    /**
     * Add a route for one configured handler. Symfony includes HEAD for GET.
     * @param list<string> $methods
     */
    public static function mount(RouteCollection $routes, string $name, string $path, array $methods, string $handler): Route
    {
        if ($methods === [] || $name === '' || !str_starts_with($path, '/') || array_diff($methods, ['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS']) !== []) {
            throw new \InvalidArgumentException('Expected a route name, absolute path and HTTP methods');
        }
        $route = new Route($path, ['_controller' => self::controller($handler)], methods: $methods);
        $routes->add($name, $route);
        return $route;
    }
}
