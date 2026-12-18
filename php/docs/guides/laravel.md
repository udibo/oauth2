# Issue an OAuth2 token through Laravel

To run an OAuth2 server in Laravel, register the issuer as a
[service container](https://laravel.com/php/docs/13.x/container) binding
and use `OAuth2Routes::mount` for each HTTP method and path. Keep
the token form intact when it passes through middleware.

For an application that only accepts tokens, [protect an API](protect-an-api.md).
To sign users in with another issuer, start with [client sign-in](add-sign-in.md).

## Test the discovery URL against the token route

This standalone test uses the Laravel 13 router without a listener.
The in-memory issuer registers one service with a fresh secret.
The router answers discovery, then handles a form POST at the token URL
from that response.

In an empty directory with 64-bit PHP 8.4 and Composer, run
`composer require udibo/oauth2-laravel:^0.1 nyholm/psr7:^1.8 illuminate/events:^13.0`.
Save this as `issuer.php` and run `php -d zend.assertions=1 issuer.php`
from that directory.

```php
<?php
require_once 'vendor/autoload.php';

use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ServerRequestFactoryInterface;
use Udibo\OAuth2\{ClientRegistration, GrantType, Secret};
use Udibo\OAuth2\Laravel\{OAuth2Routes, OAuth2ServiceProvider};
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$app = new Container();
$router = new Router(new Dispatcher($app), $app);
$factory = new Psr17Factory();
$app->instance(Illuminate\Contracts\Container\Container::class, $app);
$app->instance(ServerRequestFactoryInterface::class, $factory);
(new OAuth2ServiceProvider($app))->register();

$origin = 'https://issuer.example';
$secret = Secret::randomToken();
$client = new ClientRegistration('reports', [GrantType::ClientCredentials]);
$issuer = new MemoryAuthorizationServer(
    $factory, new ManualClock(new DateTimeImmutable()), $origin,
    clients: [[$client, $secret]],
);
$app->instance('issuer', $issuer->server);
$routes = new OAuth2Routes($router);
$routes->mount(['GET'], '/.well-known/oauth-authorization-server', 'issuer');
$routes->mount(['POST'], '/oauth2/token', 'issuer');

$discovery = Request::create($origin . '/.well-known/oauth-authorization-server');
$app->instance(Request::class, $discovery);
$response = $router->dispatch($discovery);
assert($response->getStatusCode() === 200);
$metadata = json_decode($response->getContent(), flags: JSON_THROW_ON_ERROR);
assert($metadata->token_endpoint === $origin . '/oauth2/token');

$form = http_build_query([
    'grant_type' => 'client_credentials',
    'client_id' => 'reports',
    'client_secret' => $secret->expose(),
]);
$request = Request::create(
    $metadata->token_endpoint, 'POST',
    server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'],
    content: $form,
);
$app->instance(Request::class, $request);
$response = $router->dispatch($request);
assert($response->getStatusCode() === 200);
$token = json_decode($response->getContent(), flags: JSON_THROW_ON_ERROR);
assert($token->token_type === 'Bearer');
assert(is_string($token->access_token) && $token->access_token !== '');
echo $token->token_type, PHP_EOL;
```

Expect `Bearer`. The test checks that it received a token and prints
only the type. Expose the temporary secret only to encode the form.
Never log the form or response body.

## Connect an existing Laravel application

Laravel discovers the service provider in an installed application.
Bind a complete PSR-17 factory and the [configured issuer](host-an-authorization-server.md)
in the container. Register the routes on your existing router. Laravel
supplies the current request during normal dispatch.

- **404 on discovery.** Check route group prefixes. For the origin
  issuer in this test, discovery goes at the root.
- **405 on the token request.** Check the method registered for
  `/oauth2/token`. The client submits a POST.
- **The route works but the token request fails.** Check that the raw
  form reaches the handler with its original content type. Keep the
  service endpoint separate from cookie-based browser routes and leave
  browser CSRF protection enabled.

The test covers only two endpoints. Before serving other clients,
mount the remaining endpoints you advertise, use persistent stores
and [test your integration](testing.md).
