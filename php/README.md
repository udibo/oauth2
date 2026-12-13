# Udibo OAuth2 for PHP

This port is unreleased. Follow [the PHP tracker](https://github.com/udibo/oauth2/issues/664)
for implementation and conformance status. The planned Composer package is
`udibo/oauth2` for 64-bit PHP 8.3 and later.

See the [documentation index](docs/index.md) and [PHP decisions](PORTING.md).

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
use Udibo\OAuth2\Scope;

$required = new Scope('posts:read');
$granted = new Scope('profile posts:read');
assert($required->satisfiedBy($granted));
assert(!$required->satisfiedBy(null));
```

The example runs against the development checkout. It assumes the application
has already verified the access token. A parsed scope alone cannot authenticate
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
