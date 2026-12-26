# Sign in with Udibo

With [Udibo](https://www.udibo.com/), the service hosts sign-in and issues
tokens. Your PHP backend completes the callback and enforces permission
checks. [Register a confidential application](https://www.udibo.com/docs/identity/get-started#1-register-the-application)
with the exact HTTPS callback URL. Record its issuer, client ID and
permitted scopes. Keep the client secret on the server and use a separate
registration for development.

## Start a sign-in

The following [working application](../../examples/app-with-external-auth/index.php)
uses FakeTenant as a PSR-18 transport. It needs no network or account.
The test clock and in-memory pending store live for one simulated browser
flow. The application requests an ID token and verifies it on callback.


In an empty folder, run `composer require udibo/oauth2 nyholm/psr7`. Save the following
as `signin.php` and run `php -d zend.assertions=1 signin.php`.

<!-- sample: sign-in -->
```php
<?php
require_once 'vendor/autoload.php';
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\{Scope,Secret};
use Udibo\OAuth2\Client\{ClientHttp,DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant,ManualClock};

$clock = new ManualClock(new DateTimeImmutable('2026-01-01T00:00:00Z'));
$factory = new Psr17Factory();
$issuer = 'https://example.udibo.com';
$redirect = 'https://app.example/auth/callback';
$secret = new Secret(bin2hex(random_bytes(32)));
$tenant = new FakeTenant($issuer, $factory, $clock);
$tenant->addApplication('reports', [$redirect], $secret);
$tenant->addUser('42', 'alice', ['reports:read']);
$tenant->signInAs('42');
$http = new ClientHttp($tenant, $factory, $factory);
$pending = new MemoryAuthRequestStorage($clock);

$client = new DirectClient($http, $clock, $pending, $issuer, 'reports', $redirect, clientSecret: $secret);
$login = $client->login(new Scope('openid'));
$response = $tenant->sendRequest($factory->createRequest('GET', $login->url->expose()));
$tokens = $client->callback($response->getHeaderLine('Location'));
assert($tokens->idToken !== null);
```

For the live service, replace the fixture with an HTTPS transport that
does not follow redirects. Use your registered issuer and credentials,
a real PSR-20 clock and a shared pending store. Redirect the initiating
browser to the login URL. On its return, give callback the original request
URL with the raw query intact. Bind the flow to that browser and keep
the returned credentials in a server-side session. See
[sign-in](add-sign-in.md) for browser CSRF protection.

## Check a permission

Reuse the trusted issuer and authenticated user from the sign-in.
The fixture grants read access alone. Check the specific permission for
each operation. If the check fails or the service is unavailable, stop
the operation.


Append the following to `signin.php`, omitting the second `<?php` opening tag,
then run the file again so both checks use the same tenant and tokens.

<!-- sample: check-permissions -->
```php
<?php
use Udibo\OAuth2\Client\PermissionClient;

$permissions = new PermissionClient($http, $issuer . '/api/check');
$decision = $permissions->checkPermissions($tokens->accessToken, 'reports:read');
assert($decision->allowed('reports:read'));
$denied = $permissions->checkPermissions($tokens->accessToken, 'reports:write');
assert(!$denied->allowed('reports:write'));
```

For a single project, pass a CheckResource as the third argument. See
[the project example](../../examples/permissions.php). For local testing,
configure FakeTenant with the users, permissions and resources your
application needs. Its responses are checked by the shared tenant contract.
