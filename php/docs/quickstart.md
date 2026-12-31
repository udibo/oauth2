# Start with OAuth 2.0 in PHP

Use this example to sign a user in with an authorization code and check
what the user can do. You need 64-bit PHP 8.3 or later with OpenSSL,
Sodium, Filter and mbstring. All requests stay in memory.

## Test sign-in and permissions in PHP

In an empty directory, run
`composer require udibo/oauth2:^0.11 nyholm/psr7:^1.8`.
This installs the [PHP library](https://packagist.org/packages/udibo/oauth2)
and a PSR-7 implementation with a request factory.

For an existing project, [check the upgrade guidance](stability.md)
before changing `composer.lock`. A minor release before 1.0 can include
breaking changes. Keep the Laravel or Symfony adapter at the same
version as `udibo/oauth2`.

Save the code as `local.php`. Run `php -d zend.assertions=1 local.php`
to enable the checks. The test tenant registers the callback URL and
plays the part of the identity provider. It signs Alice in with permission
to read reports.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Client\{ClientHttp, DirectClient, PermissionClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant, ManualClock};
use Udibo\OAuth2\{Scope, Secret};

$issuer = 'https://login.example';
$callback = 'https://app.example/auth/callback';
$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$tenant = new FakeTenant($issuer, $factory, $clock);
$secret = Secret::randomToken();
$tenant->addApplication('reports', [$callback], $secret);
$tenant->addUser('42', 'alice', ['reports:read']);
$tenant->signInAs('42');

$http = new ClientHttp($tenant, $factory, $factory);
$client = new DirectClient(
    $http, $clock, new MemoryAuthRequestStorage($clock),
    $issuer, 'reports', $callback, clientSecret: $secret,
);
$login = $client->login(new Scope('openid'));
$request = $factory->createRequest('GET', $login->url->expose());
$redirect = $tenant->sendRequest($request);
$result = $client->exchangeAuthorizationCode($redirect->getHeaderLine('Location'));
assert($result->tokens->idToken !== null);

$permissions = new PermissionClient($http, $issuer . '/api/check');
$answer = $permissions->checkPermissions(
    $result->tokens->accessToken, ['reports:read', 'reports:write'],
);
assert($answer->allowed('reports:read'));
assert(!$answer->allowed('reports:write'));
echo "Read allowed, write refused\n";
```

Expect `Read allowed, write refused`. The `openid` scope requests sign-in.
The ID token identifies Alice to this client. The access token goes to
the test tenant's permission endpoint, where Alice has `reports:read`
and lacks `reports:write`. That endpoint is specific to this example's
provider. Check how your provider represents permissions.

For a browser flow, [keep the pending request across the redirect](guides/add-sign-in.md).
Use a registered HTTPS callback and keep the client secret on the PHP
server. If Udibo handles sign-in, [register your PHP application](guides/use-udibo.md).

For a service acting without a user, try the client credentials example
below.

## Run the repository examples

Running these needs PHP 8.4.1 or later, which the locked development
dependencies require. From the repository's `php/` directory, run
`composer install` with development dependencies. The following commands use that checkout.
Each program exits silently when its assertions pass.

## Protect a route

Run `php -d zend.assertions=1 examples/api-service/index.php`.
The [API example](../examples/api-service/index.php) checks for HTTP 200
and the client ID `reports` with an accepted token. It also checks for 401
and a Bearer challenge when the header is missing. Start with
[API protection](guides/protect-an-api.md) for an existing issuer.

## Connect an application

Run `php -d zend.assertions=1 examples/app-with-external-auth/index.php`.
The [external issuer example](../examples/app-with-external-auth/index.php)
tests the login redirect and callback. It checks read and write permissions
in two separate requests. To see how the client binds a code to the
original sign-in attempt, [test PKCE](guides/add-sign-in.md#exercise-the-callback-with-a-test-issuer).

## Issue tokens

Run `php -d zend.assertions=1 examples/app-with-own-auth/index.php`.
The [local application](../examples/app-with-own-auth/index.php) requests
a token with the client credentials grant. The API checks that it identifies
the `reports` client and has no user. See
[hosting a server](guides/host-an-authorization-server.md) for deployment
choices.
