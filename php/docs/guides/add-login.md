# Add password sign-in

Use IdentityService for account creation and password checks. Give the
service a sign-in budget and a lockout policy. The following test creates
one account and verifies its password. These stores live for one process.

In an empty directory with 64-bit PHP 8.4, run
`composer require udibo/oauth2:^0.11`. Save this example as `login.php`
and run `php -d zend.assertions=1 login.php`. It exits silently when
the sign-in returns the same account ID that sign-up created.

```php
<?php
use Udibo\OAuth2\Identity\{DefaultAccountLockout, DefaultRateLimiter, IdentityService};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService, MemoryIdentityUserStore, MemoryLockoutStore, MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

require_once 'vendor/autoload.php';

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

## Connect the browser

Mount IdentityRoutes before a handler that consumes the request body.
Use a trusted origin and the original form bytes. Configure onAuthenticated
to [check the required second factor](add-mfa.md#test-a-php-sign-in-with-an-authenticator-code)
before rotating the session ID and signing in the user. Supply sessionUserId to bind email
verification to the current user. Return the same public response for an
unknown account and a bad password.

## Offer another sign-in method

If an existing user wants to [register a passkey](add-passkeys.md), require
a recent sign-in before starting registration. To send an email instead,
[test sign-in codes without sending mail](passwordless.md#test-delivery-without-sending-mail).
For a user who signs in through another provider, [register the callback
and keep the provider credentials on the server](social-sign-in.md).

## Deploy across workers

Install the identity users, sessions, windows and lockout SQL schemas.
Use PdoIdentityUserStore, PdoIdentitySessionService, PdoWindowStore and
PdoLockoutStore with independent connections to the same database. Use
the same account normalization for limits and lookups. Keep mail delivery
and incident logs free of passwords, codes and callback URLs.

The optional breach and CAPTCHA integrations default to continuing during
provider outages. Configure failOpen as false when availability of the
check is required. A missing CAPTCHA response still fails a configured check.
