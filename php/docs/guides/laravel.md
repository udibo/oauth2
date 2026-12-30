# Issue an OAuth2 token through Laravel

To run an OAuth2 server in Laravel, register the issuer as a
[service container](https://laravel.com/php/docs/13.x/container) binding
and use `OAuth2Routes::mount` for each HTTP method and path. Keep
the token form intact when it passes through middleware.

For an application that only accepts tokens, [protect an API](protect-an-api.md).
For browser sign-in, [serve the authorization endpoint](laravel.md#test-an-oauth2-authorization-endpoint-in-laravel)
as the issuer or [route the callback in Laravel](laravel.md#return-to-a-laravel-page-after-sign-in)
as the client.
See [client sign-in](add-sign-in.md) for the complete flow.

## Test the discovery URL against the token route

This standalone test uses the Laravel 13 router without a listener.
The in-memory issuer registers one service with a fresh secret.
The router answers discovery, then handles a form POST at the token URL
from that response.

In an empty directory with 64-bit PHP 8.4 and Composer, run
`composer require udibo/oauth2-laravel:^0.10 nyholm/psr7:^1.8 illuminate/events:^13.0`.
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

## Return to a Laravel page after sign-in

For a Laravel OAuth2 client, register an exact callback URL with the
provider. Register the matching path on your application router. Save
the intended page with the pending sign-in request so the callback
can return the user to that page.

Use the packages from the Laravel 13 example above. Save this separate
program as `client.php` and run `php -d zend.assertions=1 client.php`.
This time Laravel receives a callback from a test OpenID Connect
provider. The test checks the redirect without creating a session.

```php
<?php
require_once 'vendor/autoload.php';

use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\{RedirectResponse, Request};
use Illuminate\Routing\{CallableDispatcher, Router};
use Illuminate\Routing\Contracts\CallableDispatcher as DispatchRoute;
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\{ReturnTo, Scope, Secret};
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant, ManualClock};

$origin = 'https://app.example';
$callback = $origin . '/oidc/callback';
$issuer = 'https://login.example';
$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$tenant = new FakeTenant($issuer, $factory, $clock);
$secret = Secret::randomToken();
$tenant->addApplication('web', [$callback], $secret);
$tenant->addUser('42', 'alice');
$tenant->signInAs('42');
$client = new DirectClient(
    new ClientHttp($tenant, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer, 'web', $callback, clientSecret: $secret,
);

$app = new Container();
$app->instance(DispatchRoute::class, new CallableDispatcher($app));
$router = new Router(new Dispatcher($app), $app);
$router->get('/oidc/callback', static function (Request $request) use ($origin, $client) {
    $result = $client->exchangeAuthorizationCode($origin . $request->getRequestUri());
    if ($result->tokens->idToken === null || $result->tokens->subject === null) {
        throw new RuntimeException('Expected an OpenID Connect response');
    }
    return new RedirectResponse(ReturnTo::safe($result->returnTo));
});
$start = $client->login(new Scope('openid'), returnTo: '/orders?tab=open');
$redirect = $tenant->sendRequest($factory->createRequest('GET', $start->url->expose()));
$request = Request::create($redirect->getHeaderLine('Location'));
$app->instance(Request::class, $request);
$response = $router->dispatch($request);

assert($response->getStatusCode() === 302);
assert($response->headers->get('Location') === '/orders?tab=open');
echo "302 /orders?tab=open\n";
```

Expect `302 /orders?tab=open`. The client stores the destination during
`login`, retrieves it after the exchange and checks it with
`ReturnTo::safe` before redirecting. The router receives only the
callback. The test calls the provider in memory.

For a live application, use the configured public origin and the
original request URI, including the raw query. Bind the pending
request store to the initiating browser across both requests.
After verifying the identity, [match the account](add-sign-in.md#match-a-userinfo-response-to-a-php-sign-in)
and regenerate the Laravel session ID when establishing the login.
Keep the callback URL and token response out of logs.

## Test an OAuth2 authorization endpoint in Laravel

An authorization endpoint accepts a browser request and redirects to
the client's registered callback. Mount the issuer's authorization
path as a GET route. The [test issuer](testing.md) in this example
uses `/api/oauth2/authorize`. Use the path your issuer advertises.

Use the packages from the Laravel 13 example above. Save this separate
program as `authorize.php` and run `php -d zend.assertions=1 authorize.php`.
The test selects a user in advance and sends the authorization request
through Laravel's router.

```php
<?php
require_once 'vendor/autoload.php';

use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ServerRequestFactoryInterface;
use Udibo\OAuth2\{Scope, Secret};
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Laravel\{OAuth2Routes, OAuth2ServiceProvider};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant, ManualClock};

$app = new Container();
$router = new Router(new Dispatcher($app), $app);
$factory = new Psr17Factory();
$app->instance(Illuminate\Contracts\Container\Container::class, $app);
$app->instance(ServerRequestFactoryInterface::class, $factory);
(new OAuth2ServiceProvider($app))->register();

$issuer = 'https://login.example';
$callback = 'https://app.example/oidc/callback';
$clock = new ManualClock(new DateTimeImmutable());
$tenant = new FakeTenant($issuer, $factory, $clock);
$secret = Secret::randomToken();
$tenant->addApplication('web', [$callback], $secret);
$tenant->addUser('42', 'alice');
$tenant->signInAs('42');
$app->instance('issuer', $tenant);
$routes = new OAuth2Routes($router);
$routes->mount(['GET'], '/api/oauth2/authorize', 'issuer');

$client = new DirectClient(
    new ClientHttp($tenant, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer, 'web', $callback, clientSecret: $secret,
);
$start = $client->login(new Scope('openid'));
$request = Request::create($start->url->expose());
assert($request->getPathInfo() === '/api/oauth2/authorize');
assert($request->query->get('code_challenge_method') === 'S256');
$app->instance(Request::class, $request);
$response = $router->dispatch($request);
assert($response->getStatusCode() === 302);
$location = $response->headers->get('Location');
assert(is_string($location) && str_starts_with($location, $callback . '?'));
$tokens = $client->callback($location);
assert($tokens->idToken !== null && $tokens->subject === '42');
echo "302 S256 exchange complete\n";
```

Expect `302 S256 exchange complete`. The test checks the PKCE challenge
method and the redirect to the callback. The client exchanges the code
and verifies the ID token for subject `42`. Only the authorization request
passes through the Laravel router. Discovery and token exchange go
directly to the in-memory issuer.

Keep `FakeTenant` in tests. A deployed issuer needs [an authorization
server](host-an-authorization-server.md) that authenticates the user
and checks consent before granting access. Test those steps separately.
Keep the authorization URL and callback query out of logs.
