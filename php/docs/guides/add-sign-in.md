# Add sign-in to a PHP application

For a server-rendered application, use DirectClient. The [complete flow](../../examples/testing.php)
starts authorization, obtains consent from a private test issuer and
exchanges the returned code. In production, use the registered HTTPS
issuer, a PSR-18 transport with redirects disabled, and a PSR-20 clock.

1. Register one exact callback URL. Supply the client ID and wrap a
   confidential client's secret in Secret.
2. Bind pending state to the browser. Use a shared encrypted store when
   requests cross workers. Keep its encryption key outside the database.
3. Call login with only the scopes required. Send the returned URL to
   that browser in a redirect. Exclude the Location header from logs.
4. At the callback, construct the URL from the configured public origin and
   original request target. Preserve repeated fields. Pass it to callback
   once. Establish a new session after verification succeeds.
5. Persist replacement tokens atomically after a refresh. Remove the local
   session on logout. Never put a refresh token in browser storage.

## Browser applications

Use a [backend for frontend](../../examples/bff.php) to keep OAuth tokens
on the server. Mount its PSR-15 handler under the application origin.
Share the cookie key, pending requests and sessions across workers. Send
the configured CSRF header on every proxied request, including GET. Set
explicit upstream destinations and keep proxy responses private.

Use [Udibo](use-udibo.md) for hosted sign-in or
[run a local issuer](run-a-local-identity-provider.md) for development.

## Store credentials

Keep a MemoryTokenStorage instance private to one login session. For
persistent storage, turn the complete result into a StoredTokenBundle
using fromBundle. Encrypt its document with a key held outside the store.
On read, authenticate and decrypt the document, wrap the plaintext in
Secret, then call restore on the StoredTokenBundle. Default JSON encoding
redacts credentials and cannot persist a usable session.

Keep each token set scoped to its owner. If your application separates
the refresh credential, coordinate replacement in the same transaction.
On logout clear every copy and invalidate the browser session.

## Exercise the callback with a test issuer

Use a fresh pending store per browser in this example. In a web application,
restore the same browser's pending records during the callback. Validate the
destination before issuing a redirect.

```php
<?php
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\{ClientRegistration, GrantType, ReturnTo, Scope, Secret, User};
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());

$callback = 'https://app.example/callback';
$app = new ClientRegistration('web', [GrantType::AuthorizationCode], [$callback]);
$issuer = new MemoryAuthorizationServer(
    $factory, $clock, 'https://issuer.example',
    users: [[new User('42', 'alice'), Secret::randomToken()]],
    clients: [[$app]], scopes: new Scope('read'),
);
$client = new DirectClient(
    new ClientHttp($issuer->transport, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer->transport->issuer, 'web', $callback,
);
$start = $client->login(new Scope('read'), returnTo: '/reports');
$approved = $issuer->authorize($start->url);
$result = $client->exchangeAuthorizationCode($approved->getHeaderLine('Location'));
assert(ReturnTo::safe($result->returnTo) === '/reports');
assert($result->tokens->scope === 'read');
```

For server-rendered pages, call `Bff::readSession($request)` to seed the
initial view. Keep pages showing that state private and vary them by
Cookie. Like GET /auth/session, the method reads the browser session
without refreshing credentials. A zero expiry hint means the access
token has expired or has less than half a second left. Use `Bff::protect()` to authorize an API call.
