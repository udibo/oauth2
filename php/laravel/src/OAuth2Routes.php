<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Laravel;

use Illuminate\Routing\{Router,Route};

/** Register authorization server, PSR-15 identity pipeline or BFF handlers in Laravel's route collection. */
final readonly class OAuth2Routes
{
    /** Use the application's route collection and any active route group. */
    public function __construct(private Router $router) {}

    /**
     * Mount a PSR-15 handler by its container binding. Laravel also accepts HEAD for GET routes.
     * @param list<string> $methods
     */
    public function mount(array $methods, string $uri, string $handler): Route
    {
        if ($methods === [] || $handler === '' || $uri === '' || array_diff($methods, ['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS']) !== []) {
            throw new \InvalidArgumentException('Expected an OAuth route, handler binding and HTTP methods');
        }
        return $this->router->match($methods, $uri, ['uses' => '\\' . HandlerController::class . '@__invoke','udibo_handler' => $handler]);
    }
}
