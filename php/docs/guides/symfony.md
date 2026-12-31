# Test an OAuth2 server and OpenID discovery in Symfony

For a Symfony application that issues tokens, register the PSR-15
authorization server under a fixed service ID. Map that ID to a handler
name in `UdiboOAuth2Bundle`. Use the same handler name when you add
each [Symfony route](https://symfony.com/doc/current/routing.html).

To accept access tokens in a Symfony API, start with
[API protection](protect-an-api.md). To sign in through an existing
provider, use [client sign-in](add-sign-in.md). If Symfony Security owns
the login, follow [Symfony's OpenID Connect setup](https://symfony.com/doc/current/security/oidc_login.html)
to configure its authenticator and callback routes. If your own controller
handles the callback, [test account matching](symfony.md#test-openid-connect-login-in-symfony)
and [handle cancellation](symfony.md#handle-a-cancelled-authorization-in-symfony).

## Check the provider's public key URL

An OpenID Connect client reads `jwks_uri` from the
[discovery document](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).
Test both routes together so you catch a mismatch between the URL
the server advertises and the one Symfony serves.

In an empty directory with 64-bit PHP 8.4 and Composer, run
`composer require udibo/oauth2-symfony:^0.11 nyholm/psr7:^1.8`.
Save this as `issuer.php` and run `php -d zend.assertions=1 issuer.php`
from that directory.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ServerRequestFactoryInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Controller\ContainerControllerResolver;
use Symfony\Component\Routing\{RequestContext, RouteCollection};
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Server\SigningKeys;
use Udibo\OAuth2\Symfony\{OAuth2Routes, UdiboOAuth2Bundle};
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$origin = 'https://issuer.example';
$factory = new Psr17Factory();
$issuer = new MemoryAuthorizationServer(
    $factory, new ManualClock(new DateTimeImmutable()), $origin,
    keys: new SigningKeys([SigningKey::generate()]),
);
$services = new ContainerBuilder();
$services->setParameter('kernel.environment', 'test');
$services->setParameter('kernel.debug', false);
$services->setParameter('kernel.build_dir', sys_get_temp_dir());
$services->registerExtension((new UdiboOAuth2Bundle())->getContainerExtension());
$services->set(ServerRequestFactoryInterface::class, $factory);
$services->set('app.issuer', $issuer->server);
$services->loadFromExtension('udibo_oauth2', ['handlers' => ['issuer' => 'app.issuer']]);
$services->compile();

$routes = new RouteCollection();
OAuth2Routes::mount($routes, 'discovery', '/.well-known/openid-configuration', ['GET'], 'issuer');
OAuth2Routes::mount($routes, 'keys', '/jwks', ['GET'], 'issuer');
$matcher = new UrlMatcher($routes, new RequestContext());
$resolver = new ContainerControllerResolver($services);
$get = static function (string $url) use ($matcher, $resolver): object {
    $request = Request::create($url);
    $matcher->getContext()->fromRequest($request);
    $request->attributes->add($matcher->matchRequest($request));
    $response = $resolver->getController($request)($request);
    assert($response->getStatusCode() === 200);
    return json_decode($response->getContent(), flags: JSON_THROW_ON_ERROR);
};

$metadata = $get($origin . '/.well-known/openid-configuration');
assert($metadata->issuer === $origin);
assert($metadata->jwks_uri === $origin . '/jwks');
$keys = $get($metadata->jwks_uri);
assert(count($keys->keys) === 1);
assert($keys->keys[0]->alg === 'ES256' && !isset($keys->keys[0]->d));
echo $keys->keys[0]->alg, PHP_EOL;
```

Expect `ES256`. The test compiles the bundle configuration, matches
both paths and invokes the controllers in memory. It checks that the
public EC key omits the private parameter `d`. It does not process
a login or validate an ID token.

## Diagnose a missing document

| Symptom | Check |
| --- | --- |
| Symfony cannot resolve the controller | Match the route handler name `issuer` to its key in `handlers`. The value `app.issuer` names the actual service. |
| The route matches but discovery returns 404 | Check that the server has signing keys and that the configured discovery path reaches it. |
| The document loads but the key set fails | Compare the advertised `jwks_uri` with the public route and any proxy prefix. |

In an application, register `UdiboOAuth2Bundle` in `config/bundles.php`
and configure the services in the application's container. This example
generates a key per test. For a persistent issuer, protect signing keys
across restarts and keep prior verification keys available until the
tokens they signed expire. [Configure the other issuer endpoints](host-an-authorization-server.md)
before you connect clients.

## Handle a cancelled authorization in Symfony

An OAuth2 client can receive an `access_denied` response when the user
declines consent. Pass the callback through the client before showing
a cancellation page. The client checks the pending request and issuer
for both approval and denial.

Use the packages from the Symfony example above. Save this separate
program as `client.php` and run `php -d zend.assertions=1 client.php`.
It assigns a controller directly to the request and runs Symfony's
HTTP kernel in memory. It tests two independent authorization attempts.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\{RedirectResponse, Request, Response};
use Symfony\Component\HttpKernel\Controller\ControllerResolver;
use Symfony\Component\HttpKernel\HttpKernel;
use Udibo\OAuth2\{ClientRegistration, ErrorCode, GrantType, OAuth2Error, Scope, Secret, User};
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$origin = 'https://app.example';
$callback = $origin . '/oauth/callback';
$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$app = new ClientRegistration('web', [GrantType::AuthorizationCode], [$callback]);
$issuer = new MemoryAuthorizationServer(
    $factory, $clock, 'https://login.example',
    users: [[new User('42', 'alice'), Secret::randomToken()]],
    clients: [[$app]], scopes: new Scope('read'),
);
$client = new DirectClient(
    new ClientHttp($issuer->transport, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer->transport->issuer, 'web', $callback,
);
$controller = static function (Request $request) use ($origin, $client): Response {
    try {
        $result = $client->exchangeAuthorizationCode($origin . $request->getRequestUri());
    } catch (OAuth2Error $error) {
        if ($error->error !== ErrorCode::AccessDenied) {
            throw $error;
        }
        return new RedirectResponse('/connect/cancelled');
    }
    assert($result->tokens->scope === 'read');
    return new RedirectResponse('/connect/done');
};

$kernel = new HttpKernel(new EventDispatcher(), new ControllerResolver());
foreach ([false, true] as $approved) {
    $start = $client->login(new Scope('read'));
    $redirect = $issuer->authorize($start->url, approve: $approved);
    $request = Request::create($redirect->getHeaderLine('Location'));
    $request->attributes->set('_controller', $controller);
    $response = $kernel->handle($request);
    $path = $response->headers->get('Location');
    assert($response->getStatusCode() === 302);
    assert($path === ($approved ? '/connect/done' : '/connect/cancelled'));
    echo $path, PHP_EOL;
}
```

Expect `/connect/cancelled` followed by `/connect/done`. These are the
application's own redirects. The successful request grants `read`.
This OAuth example requests API access. For an authenticated account,
use [OpenID Connect](add-sign-in.md#match-a-userinfo-response-to-a-php-sign-in).

In your application, register a GET route for `/oauth/callback` and
restore the pending request store for the initiating browser.
Use the original request URI with the configured public origin.
Keep the default error page generic and avoid logging the callback URL.
Only treat `access_denied` as a refusal. A failed exchange or missing
pending request needs a separate error path.

## Test OpenID Connect login in Symfony

Use the configured issuer and verified subject together to find the
local account. Two providers can assign the same subject to different
people. This test sends two callbacks to a Symfony controller. Both
identities are valid, but only one has an account.

Use the packages from the Symfony example above. Save this separate
program as `login.php` and run `php -d zend.assertions=1 login.php`.
The [test issuer](testing.md) handles authorization, token exchange
and UserInfo in memory.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\{RedirectResponse, Request, Response};
use Symfony\Component\HttpKernel\Controller\ControllerResolver;
use Symfony\Component\HttpKernel\HttpKernel;
use Udibo\OAuth2\{Scope, Secret};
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
$tenant->addUser('42', 'alice', name: 'Alice');
$tenant->addUser('43', 'bob', name: 'Bob');
$client = new DirectClient(
    new ClientHttp($tenant, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer, 'web', $callback, clientSecret: $secret,
);

$accounts = [$issuer => ['42' => 'local-17']];
$controller = static function (Request $request) use ($origin, $issuer, $client, $accounts): Response {
    $tokens = $client->callback($origin . $request->getRequestUri());
    if ($tokens->idToken === null || $tokens->subject === null) {
        throw new RuntimeException('Expected a verified identity');
    }
    $account = $accounts[$issuer][$tokens->subject] ?? null;
    if ($account === null) {
        return new Response('Unknown account', 403);
    }
    $profile = $client->getUserInfo($tokens);
    assert($profile->sub === $tokens->subject);
    assert($account === 'local-17');
    return new RedirectResponse('/account');
};

$kernel = new HttpKernel(new EventDispatcher(), new ControllerResolver());
foreach (['43', '42'] as $subject) {
    $tenant->signInAs($subject);
    $start = $client->login(new Scope('openid profile'));
    $redirect = $tenant->sendRequest($factory->createRequest('GET', $start->url->expose()));
    $request = Request::create($redirect->getHeaderLine('Location'));
    $request->attributes->set('_controller', $controller);
    $response = $kernel->handle($request);
    assert($response->getStatusCode() === ($subject === '42' ? 302 : 403));
    assert($response->headers->get('Location') === ($subject === '42' ? '/account' : null));
    echo $response->getStatusCode(), PHP_EOL;
}
```

Expect `403` followed by `302`. The controller refuses subject `43`.
For subject `42`, the lookup finds `local-17` and the UserInfo subject
matches the verified ID token. Symfony redirects to `/account`.

This tests the controller through `HttpKernel`. It skips route matching
and the Symfony Security authenticator, and creates no application
session. In a live app, bind the pending request to the initiating
browser. Establish a new session only after verifying the identity
and matching the account.
