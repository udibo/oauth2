# Add a second factor

Require recent authentication before enrollment. Bind the user ID to the
verified session. Use `MfaService` to begin enrollment and show the provisioning
URI to that user over HTTPS. Keep the URI and secret out of logs and caches.

## Test a PHP sign-in with an authenticator code

This test starts with a verified account. It registers an authenticator,
confirms enrollment and checks a fresh code at the next sign-in. The test
clock and simulated device let you do this without waiting for a new code.

In a new directory, run `composer require udibo/oauth2`. Save the program
as `factor.php` and run `php -d zend.assertions=1 factor.php`.

```php
<?php
use Udibo\OAuth2\Crypto\Totp;
use Udibo\OAuth2\Identity\{DefaultRateLimiter, MfaMethod, MfaService, MfaVerified};
use Udibo\OAuth2\Store\{MemoryMfaStore, MemoryRateLimitStore};
use Udibo\OAuth2\Testing\ManualClock;

require_once 'vendor/autoload.php';

$clock = new ManualClock(new DateTimeImmutable());
$mfa = new MfaService(
    new MemoryMfaStore(),
    $clock,
    new DefaultRateLimiter(new MemoryRateLimitStore()),
);
$user = '42';
$start = $mfa->startEnrollment($user, 'Reports', 'alice');
assert(!$mfa->isEnrolled($user));
assert($start->otpauthUri->expose() !== '');

// Test only. In the app the user enters a code from their device.
$device = Totp::decode($start->base32->expose());
$confirmation = $mfa->confirmEnrollment($user, Totp::code($device, $clock));
assert($confirmation !== null && $mfa->isEnrolled($user));

$clock->advance(30);
$result = $mfa->verify($user, Totp::code($device, $clock));
assert($result instanceof MfaVerified && $result->method === MfaMethod::Totp);
echo "Second factor verified\n";
```

Expect `Second factor verified`. The confirmation uses the code for
the current 30-second step. The test advances the clock for a later
sign-in. In your app, use the system clock and pass the submitted code
as a `Secret`. Keep code generation on the user's device. A null
confirmation leaves enrollment incomplete. After confirmation, show
the recovery codes once and require fresh authentication to replace
them or disable MFA.

## When does the app get an access token?

In the authorization code flow, the authenticator code verifies the
second factor. Keep it out of the OAuth token request. After the
[password check](add-login.md#connect-the-browser),
hold the pending sign-in in a short-lived record bound to the browser.
Create the signed-in session only after `verify()` returns `MfaVerified`.
Handle refusal and throttling without revealing the factor.

If a client requested access, [resume the pending authorization
request](host-an-authorization-server.md#add-interactive-authorization)
after verification. Check the requested permissions and ask for consent
before granting access. Only then can the server return an authorization
code. The client [exchanges that code with its PKCE verifier](add-sign-in.md#exercise-the-callback-with-a-test-issuer)
to get tokens. A refused factor must leave the client without a code.

Use `PdoMfaStore` and a `DefaultRateLimiter` backed by `PdoWindowStore` in
production. `MfaService` requires a limiter because an in-memory budget starts
empty on every PHP-FPM request. `MemoryRateLimitStore` only suits one long-lived
worker or tests.
