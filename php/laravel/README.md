# OAuth 2.0 for Laravel

For a published version, install udibo/oauth2-laravel with a PSR-17
implementation such as nyholm/psr7. Laravel discovers OAuth2ServiceProvider.
Bind Psr\Http\Message\ServerRequestFactoryInterface to the complete factory.
The same object must also implement the stream, uploaded file and response
factory interfaces.

## Check which requests reach the token endpoint

In an empty directory with 64-bit PHP 8.4, run
`composer require udibo/oauth2-laravel:^0.2 illuminate/events:^13.0`.
Save this as `routes.php` and run `php -d zend.assertions=1 routes.php`.

```php
<?php
require_once 'vendor/autoload.php';

use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Udibo\OAuth2\Laravel\OAuth2Routes;

$app = new Container();
$router = new Router(new Dispatcher($app), $app);
(new OAuth2Routes($router))->mount(['POST'], '/oauth2/token', 'issuer');
$routes = $router->getRoutes();
$post = $routes->match(Request::create('/oauth2/token', 'POST'));
assert($post->getAction('udibo_handler') === 'issuer');
try {
    $routes->match(Request::create('/oauth2/token', 'GET'));
    throw new LogicException('The token route accepted GET');
} catch (MethodNotAllowedHttpException $error) {
    assert($error->getStatusCode() === 405);
    echo "POST matched, GET refused", PHP_EOL;
}
```

Expect `POST matched, GET refused`. Matching a route does not invoke
the handler. To send a form through the controller, bind the handler
and factory and [test the Laravel token request](https://github.com/udibo/oauth2/blob/main/php/docs/guides/laravel.md).

See the [PHP server guide](https://www.udibo.com/docs/oauth2/php/guides/host-an-authorization-server)
or [compare who runs the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).


## Protect an API

Bind Udibo\OAuth2\Resource\ResourceServer to the verifier for your API.
Apply the oauth2.resource middleware to protected routes. Read the verified
token and user from the AuthenticatedContext::class request attribute.
Check scopes and permissions before returning protected data.

The [example application routes](examples/routes.php) mount a configured
PSR-15 handler by its Laravel service name. Use a dedicated host for the
catch-all route. On a shared host, mount only the handler's paths and
methods. Register these routes outside middleware that decrypts or
rewrites cookies, consumes bodies or changes protocol fields. Keep CSRF
protection on application forms. The BFF checks its own CSRF header.

The shared server and BFF suites dispatch through these routes. The
application owns the stores and creates request-scoped handler bindings.

Laravel includes HEAD when registering GET. The handler still decides
which methods each endpoint permits. To add sign-in, compose IdentityRoutes
middleware with your authorization server using the
[identity example](examples/identity.php) and bind the resulting handler.
