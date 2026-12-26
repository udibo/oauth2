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
   original request target. Preserve repeated fields. Pass it once to
   `exchangeAuthorizationCode`. Establish a new session after verification succeeds.
5. Persist replacement tokens atomically after a refresh. Remove the local
   session on logout. Never put a refresh token in browser storage.

After the callback, test what the signed-in user can do.
The [PHP quickstart](../quickstart.md#test-sign-in-and-permissions-in-php)
checks an allowed read and a refused write with the same access token.

For an OpenID Connect client, [verify the identity and fetch a profile](add-sign-in.md#match-a-userinfo-response-to-a-php-sign-in).

- In Laravel, [serve the authorization endpoint](laravel.md#test-an-oauth2-authorization-endpoint-in-laravel)
  as the issuer or [handle the callback](laravel.md#return-to-a-laravel-page-after-sign-in)
  as the client.
- In Symfony, [match an OpenID Connect identity to an account](symfony.md#test-openid-connect-login-in-symfony)
  or [handle a cancelled authorization](symfony.md#handle-a-cancelled-authorization-in-symfony).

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

The `udibo/oauth2` package supports the authorization code flow with
S256 PKCE on a PHP server. `DirectClient::login` saves the verifier in
the pending request. It sends the [challenge](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2)
to the browser. `exchangeAuthorizationCode` claims the pending request
once and submits the verifier with the code.

Run this test in an empty directory with 64-bit PHP 8.4 and Composer.
Install the library and a PSR-17 factory with
`composer require udibo/oauth2:^0.3 nyholm/psr7:^1.8`.
Save the following as `pkce.php` and run
`php -d zend.assertions=1 pkce.php`.

```php
<?php
require_once 'vendor/autoload.php';

use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\{ClientRegistration, GrantType, Pkce, ReturnTo, Scope, Secret, User};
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
$pending = new MemoryAuthRequestStorage($clock);
$client = new DirectClient(
    new ClientHttp($issuer->transport, $factory, $factory),
    $clock, $pending,
    $issuer->transport->issuer, 'web', $callback,
);
$start = $client->login(new Scope('read'), returnTo: '/reports');
$record = $pending->get($start->state->expose());
assert($record !== null);
parse_str(parse_url($start->url->expose(), PHP_URL_QUERY), $query);
assert($query['code_challenge_method'] === 'S256');
assert($query['code_challenge'] === Pkce::challenge($record->codeVerifier));
assert(!array_key_exists('code_verifier', $query));

$approved = $issuer->authorize($start->url);
$result = $client->exchangeAuthorizationCode($approved->getHeaderLine('Location'));
assert(ReturnTo::safe($result->returnTo) === '/reports');
assert($result->tokens->scope === 'read');
assert($pending->get($start->state->expose()) === null);
echo "S256 exchange complete\n";
```

Expect `S256 exchange complete`. The test checks that the challenge
matches the stored verifier and the pending record disappears. It
inspects only the authorization URL generated by this test. Pass the
original callback URL to the client without rebuilding its query with
`parse_str`, which can lose repeated parameters.

This public registration exercises PKCE without a client secret.
For a confidential client, authenticate the client as well. Restore the
initiating browser's pending store on the callback and validate the
destination before redirecting.

For server-rendered pages, call `Bff::readSession($request)` to seed the
initial view. Keep pages showing that state private and vary them by
Cookie. Like GET /auth/session, the method reads the browser session
without refreshing credentials. A zero expiry hint means the access
token has expired or has less than half a second left. Use `Bff::protect()` to authorize an API call.

## Match a UserInfo response to a PHP sign-in

Request `openid` for sign-in and `profile` for profile fields. Store the
issuer and the verified subject together as the account key. A display
name can change, and two issuers can use the same subject for different
people.

This PHP OpenID Connect client uses an in-memory issuer. In an empty
directory with 64-bit PHP 8.4, run
`composer require udibo/oauth2:^0.3 nyholm/psr7:^1.8`.
Save this as `account.php` and run
`php -d zend.assertions=1 account.php`.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\{Scope, Secret};
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\{FakeTenant, ManualClock};

$origin = 'https://login.example';
$callback = 'https://app.example/callback';
$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$tenant = new FakeTenant($origin, $factory, $clock);
$secret = Secret::randomToken();
$tenant->addApplication('web', [$callback], $secret);
$tenant->addUser('42', 'alice', name: 'Alice');
$tenant->signInAs('42');
$client = new DirectClient(
    new ClientHttp($tenant, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $origin, 'web', $callback, clientSecret: $secret,
);

$start = $client->login(new Scope('openid profile'));
$redirect = $tenant->sendRequest($factory->createRequest('GET', $start->url->expose()));
$tokens = $client->callback($redirect->getHeaderLine('Location'));
if ($tokens->idToken === null || $tokens->subject === null) {
    throw new RuntimeException('Expected a verified identity');
}
$account = [$origin, $tokens->subject];
$profile = $client->getUserInfo($tokens);
assert($account === ['https://login.example', '42']);
assert($profile->sub === $tokens->subject);
assert($profile->name === 'Alice');
echo "Profile matched\n";
```

Expect `Profile matched`. The callback verifies the returned ID token
against the configured issuer, client and signing keys. The code stops
if the provider omitted the ID token or no subject was verified.
`getUserInfo` sends the access token to the provider and checks that
the [returned subject matches](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse).
The test expects a name because it seeded one. Real providers may
omit optional profile fields even when you request them.

In a web application, restore the initiating browser's pending request
store before calling `callback`. Keep tokens on the server. Send only
the fields your interface needs to the browser.
