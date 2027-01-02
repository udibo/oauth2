# Udibo OAuth2 for PHP

Install with `composer require udibo/oauth2` from
[Packagist](https://packagist.org/packages/udibo/oauth2). It supports 64-bit
PHP 8.3 and later.

To run your first PHP OAuth 2.0 example, [sign in locally and check
permissions](https://www.udibo.com/docs/oauth2/php/quickstart). The
example uses an in-memory issuer and a test account.

See the [documentation index](docs/index.md) and [PHP decisions](PORTING.md).

Before updating, follow the [0.x upgrade steps for PHP](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).

## Test a PHP OAuth2 server in 20 lines

In an empty directory, run
`composer require udibo/oauth2:^0.12 nyholm/psr7:^1.8`.
Use PHP 8.3 or later with 64-bit integers. Save the following code
as `issuer.php` and run `php -d zend.assertions=1 issuer.php` from
that directory. It sends a discovery request in memory.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$origin = 'https://issuer.example';
$factory = new Psr17Factory();
$issuer = new MemoryAuthorizationServer(
    $factory, new ManualClock(new DateTimeImmutable()), $origin,
);
$request = $factory->createServerRequest(
    'GET', $origin . '/.well-known/oauth-authorization-server',
);
$response = $issuer->server->handle($request);
assert($response->getStatusCode() === 200);
$metadata = json_decode((string) $response->getBody(), flags: JSON_THROW_ON_ERROR);
assert($metadata->issuer === $origin);
assert($metadata->token_endpoint === $origin . '/oauth2/token');
echo $metadata->token_endpoint, PHP_EOL;
```

Expect `https://issuer.example/oauth2/token`. This fixture mounts
the token endpoint under `/oauth2` and serves discovery at the issuer
root. Change both the advertised URL and the route if you move it.

| Task | Start here |
| --- | --- |
| Issue a service token in Laravel | [Exercise the token route](docs/guides/laravel.md) |
| Run a PHP OpenID Connect provider in Symfony | [Test discovery and public keys](docs/guides/symfony.md) |
| Embed an OAuth2 server in a PHP app | [Test discovery and token routes under a path](docs/guides/host-an-authorization-server.md#mount-a-php-oauth2-server-under-a-path) |

Browse the [PHP guides](https://www.udibo.com/docs/oauth2/php)
or [compare who runs the issuer and stores accounts](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## Protecting an API

See the [runnable resource server](examples/resource.php) for a verified
request using a local token store. Pass a JwksTokenReader for signed access
tokens, an IntrospectionTokenReader for opaque tokens, or a CombinedTokenReader
for both. Register ResourceServer as PSR-15 middleware and read the verified
context from the request attribute named by AuthenticatedContext::class.

## Checking a resource scope

Use exact set containment for the default policy. A missing scope grants no
permissions.

```php
<?php
require_once 'vendor/autoload.php';

use Udibo\OAuth2\Scope;

$required = new Scope('posts:read');
$granted = new Scope('profile posts:read');
assert($required->satisfiedBy($granted));
assert(!$required->satisfiedBy(null));
```

Run this from the directory where you installed the package with Composer.
It assumes the application has already verified the access token. A parsed scope alone cannot authenticate
a request.

See the [three loopback HTTP examples](examples/README.md) for runnable routes.

## Connect a client

Use [DirectClient](docs/guides/add-sign-in.md) for server-side sign-in.
The [external application](examples/app-with-external-auth/index.php)
executes the callback and checks permissions against a fake issuer.
A [browser backend](examples/bff.php) keeps credentials on the server.

## Issue tokens

The [local issuer example](examples/app-with-own-auth/index.php) exercises
a client credentials grant and uses the token at a protected API.
See [hosting an authorization server](docs/guides/host-an-authorization-server.md)
or [use Udibo](docs/guides/use-udibo.md) for hosted sign-in.

## Check a password

This single-worker example enables a sign-in budget and account lockout.
Across workers, supply shared account, rate-limit and lockout stores.
Issue a session only after any required second factor also succeeds.

```php
<?php
require_once 'vendor/autoload.php';

use Udibo\OAuth2\Identity\{DefaultAccountLockout, DefaultRateLimiter, IdentityService};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService, MemoryIdentityUserStore, MemoryLockoutStore, MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

$clock = new ManualClock(new DateTimeImmutable());
$accounts = new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock));
$identity = new IdentityService(
    $accounts,
    signInLimiter: new DefaultRateLimiter(new MemoryRateLimitStore()),
    lockout: new DefaultAccountLockout(new MemoryLockoutStore($clock), $clock),
);
$password = new Secret(bin2hex(random_bytes(16)));
$account = $identity->signUp(['login' => 'alice'], $password);
$verified = $identity->signIn('alice', $password);
assert($verified?->id() === $account->id());
```
