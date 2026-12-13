<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Laravel;

use Illuminate\Contracts\Container\Container;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Psr\Http\Message\{ServerRequestFactoryInterface,StreamFactoryInterface,ResponseFactoryInterface,UploadedFileFactoryInterface};
use Udibo\OAuth2\Bridge\HttpFoundationBridge;

/** Discoverable provider for PSR-15 routes and API protection. */
final class OAuth2ServiceProvider extends ServiceProvider
{
    /** Resolve the application's factory on demand without retaining request state. */
    public function register(): void
    {
        $this->app->bindIf(HttpFoundationBridge::class, static function (Container $app): HttpFoundationBridge {
            if (!$app->bound(ServerRequestFactoryInterface::class)) {
                throw new \LogicException('Install a PSR-17 implementation such as nyholm/psr7 and bind ServerRequestFactoryInterface');
            }
            $factory = $app->make(ServerRequestFactoryInterface::class);
            if (!$factory instanceof StreamFactoryInterface || !$factory instanceof UploadedFileFactoryInterface || !$factory instanceof ResponseFactoryInterface) {
                throw new \LogicException('Bind a complete PSR-17 factory for server requests, streams, uploaded files and responses');
            }
            return new HttpFoundationBridge($factory);
        });
    }

    /** Apply oauth2.resource to routes after binding a configured ResourceServer. */
    public function boot(Router $router): void
    {
        $router->aliasMiddleware('oauth2.resource', ResourceMiddleware::class);
    }
}
