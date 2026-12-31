# Host an authorization server for your application

Run the [service account example](../../examples/app-with-own-auth/index.php)
to issue a credential and verify it at an API in the same process.
The reports client can use only the client credentials grant. The server
permits reports:read and the API requires it. Follow the
[quickstart command](../quickstart.md#issue-tokens) to check that the
API sees the service account without a signed-in user.

`udibo/oauth2` is [MIT licensed](https://github.com/udibo/oauth2/blob/3fb23bb47a7ef52ed2f3d4731010b247b3006110/php/LICENSE).
Before choosing a release, compare [published versions on Packagist](https://packagist.org/packages/udibo/oauth2)
with [the changelog through 0.2.0](https://github.com/udibo/oauth2/blob/3fb23bb47a7ef52ed2f3d4731010b247b3006110/php/CHANGELOG.md),
released on December 19, 2026. Test the routes and scopes below with
the version in your application's `composer.lock`.

If you are coming from another PHP server, see
[Laravel Passport alternatives](https://www.udibo.com/docs/identity/compare/laravel-passport-alternatives) or
[League OAuth2 Server alternatives](https://www.udibo.com/docs/identity/compare/league-oauth2-server-alternatives).

For framework setup, [test a token request through Laravel](laravel.md)
or [check OpenID discovery and public keys through Symfony](symfony.md).

## Wire the services

Set ServerServices to the public HTTPS issuer. Pass a client registry,
token store, clock and the grants you intend to enable. Supply the PSR-17
factories to AuthorizationServer. Mount it as a PSR-15 handler and preserve
the raw query and form bytes. Return its headers, body and status unchanged.

Use the PDO schema for your database and independent handles per worker.
Keep keys and database credentials out of the application repository.
For signed tokens, configure SigningKeys and publish only public keys.
Introduce the next verification key before signing with it and retain the
previous public key while issued tokens remain valid.

## Mount a PHP OAuth2 server under a path

If your issuer runs at the origin with no path prefix, start with
[discovery at the issuer root](../../README.md#test-a-php-oauth2-server-in-20-lines).

If your issuer is `https://issuer.example/accounts`, where should a
client fetch OAuth metadata? [RFC 8414, Section 3.1](https://www.rfc-editor.org/rfc/rfc8414.html#section-3.1)
puts the well-known path **before** `/accounts`. The token endpoint
can still be under `/accounts`. Read its URL from the metadata.

This example embeds the PSR-15 `AuthorizationServer` in a PHP process.
It calls the dispatcher with PSR-7 requests and checks both paths
without starting a listener. The worker can request a client credentials
token for reading reports.

In an empty directory with 64-bit PHP 8.4 and Composer, run
`composer require udibo/oauth2:^0.11 nyholm/psr7:^1.8`.
Save this as `mounted.php` and run `php -d zend.assertions=1 mounted.php`.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\{Factory\Psr17Factory, ServerRequest};
use Udibo\OAuth2\{ClientRegistration, GrantType, Scope, Secret};
use Udibo\OAuth2\Server\{AuthorizationServer, ServerServices};
use Udibo\OAuth2\Store\{MemoryClientService, MemoryTokenStore, MemoryUserService};
use Udibo\OAuth2\Testing\ManualClock;

$issuer = 'https://issuer.example/accounts';
$clock = new ManualClock(new DateTimeImmutable());
$users = new MemoryUserService();
$clients = new MemoryClientService($users);
$credential = Secret::randomToken();
$clients->add(new ClientRegistration('worker', [GrantType::ClientCredentials]), $credential);
$services = new ServerServices(
    $issuer, $clients, new MemoryTokenStore($clients, $users, $clock), $clock,
    clientCredentials: true, scopes: new Scope('reports:read'),
);
$factory = new Psr17Factory();
$server = new AuthorizationServer($services, $factory, $factory);

$wrong = $server->handle(new ServerRequest(
    'GET', $issuer . '/.well-known/oauth-authorization-server',
));
assert($wrong->getStatusCode() === 404);

$metadata = $server->handle(new ServerRequest(
    'GET', 'https://issuer.example/.well-known/oauth-authorization-server/accounts',
));
assert($metadata->getStatusCode() === 200);
$document = json_decode((string) $metadata->getBody(), flags: JSON_THROW_ON_ERROR);
assert($document->issuer === $issuer);
assert($document->grant_types_supported === ['client_credentials']);
assert($document->token_endpoint === $issuer . '/token');

$get = $server->handle(new ServerRequest('GET', $document->token_endpoint));
assert($get->getStatusCode() === 405);
assert($get->getHeaderLine('Allow') === 'POST');

$post = $server->handle(new ServerRequest(
    'POST', $document->token_endpoint,
    ['Content-Type' => 'application/x-www-form-urlencoded'],
    http_build_query([
        'grant_type' => 'client_credentials',
        'client_id' => 'worker',
        'client_secret' => $credential->expose(),
        'scope' => 'reports:read',
    ]),
));
assert($post->getStatusCode() === 200);
$issued = json_decode((string) $post->getBody(), flags: JSON_THROW_ON_ERROR);
assert($issued->scope === 'reports:read');
assert(is_string($issued->access_token) && $issued->access_token !== '');
foreach ([$wrong, $metadata, $get, $post] as $response) {
    echo $response->getStatusCode(), PHP_EOL;
}
```

Expect four status codes, one per line.

| Request | Result | What it tells you |
| --- | --- | --- |
| GET `/accounts/.well-known/oauth-authorization-server` | 404 | Appending the metadata path to this issuer misses the route. |
| GET `/.well-known/oauth-authorization-server/accounts` | 200 | The document names the issuer and advertises `/accounts/token`. |
| GET `/accounts/token` | 405 | The route exists. The `Allow` header calls for POST. |
| POST `/accounts/token` | 200 | The form request gets a token with the read scope. |

If the metadata request works in the test but gets a 404 in your app,
check the path reaching the dispatcher. Forwarding only requests under
`/accounts/` misses the metadata route. Stripping `/accounts` before
the token request reaches the dispatcher also breaks this configuration.
Check the public origin at your HTTP boundary. The dispatcher selects
its route by path.

The test uses in-memory stores and generates a temporary worker
credential. For a deployed service, share durable storage across
workers and load the credential from secret storage. Keep token
responses and form bodies out of logs. To test the same grant through
a client, [check a refused write scope](host-an-authorization-server.md#exercise-the-machine-grant).

## Load a client registration from your own database

A second PHP worker needs the same client registration as the first.
`PdoClientService` stores the allowed grants and callback URLs in the
application's database. This example registers one public client, closes
the connection and looks up the client through a new connection.

Use PHP 8.4 with `pdo_sqlite` and install `udibo/oauth2` with Composer.
Save this as `clients.php` alongside `vendor/`. Run
`php -d zend.assertions=1 clients.php` from that directory.

```php
<?php
declare(strict_types=1);

require_once 'vendor/autoload.php';

use Composer\InstalledVersions;
use Udibo\OAuth2\{ClientRegistration, GrantType};
use Udibo\OAuth2\Store\{PdoClientService, PdoUserService};

$schema = InstalledVersions::getInstallPath('udibo/oauth2') . '/schema/principals.sql';
$databasePath = tempnam(sys_get_temp_dir(), 'clients-');
if ($databasePath === false) {
    throw new RuntimeException('Cannot create temporary database');
}

try {
    $dsn = 'sqlite:' . $databasePath;
    $db = new PDO($dsn);
    $db->exec(file_get_contents($schema));
    $clients = new PdoClientService($db, new PdoUserService($db));
    $callback = 'https://reports.example/callback';
    $clients->add(new ClientRegistration('reports', [GrantType::AuthorizationCode], [$callback]));
    unset($clients, $db);

    $other = new PDO($dsn);
    $lookup = new PdoClientService($other, new PdoUserService($other));
    assert($lookup->get('unknown') === null);
    $client = $lookup->get('reports');
    assert($client?->grants === [GrantType::AuthorizationCode]);
    assert($client->redirectUris === [$callback]);
    echo $client->redirectUris[0], PHP_EOL;
} finally {
    unset($db, $clients, $other, $lookup);
    unlink($databasePath);
}
```

Expect `https://reports.example/callback`. The lookup for the unknown
client returns `null`. Using `sqlite::memory:` for each connection would
give the second connection an empty database, with no registration table.

The temporary file is only for the test. In an application, install the
schema once and use separate connections to the same persistent database.
Looking up a registration tells you what that client may request. It
does not establish that a caller controls a confidential client.
Check [storage behavior across workers](testing.md#check-your-own-implementation)
before serving traffic.

## Add interactive authorization

Register the exact redirect URI. Provide AuthorizationCodeGrant with
one-time code storage, a callback to resolve the signed-in account and
a consent decision. Verify PKCE and bind sign-in to the pending request.
Require a fresh session or explicit consent when the request calls for
it. Add [account login](add-login.md) before enabling browser sign-in.
If the account requires MFA, [verify the second factor before issuing
an authorization code](add-mfa.md#when-does-the-app-get-an-access-token).

Run the [store contracts](testing.md) before deploying custom storage.

## Preview callbacks

Prefer exact callback registrations. When a preview deployment needs a
wildcard, create a PublicSuffixList and check the proposed URL with
RedirectUri::checkPattern before saving it. Reject any violation. Supply
the same list as the isPublicSuffix argument to ServerServices. The
server otherwise ignores wildcard registrations. Restrict preview hosts
to a parent domain you control and keep the registered path fixed.

## Exercise the machine grant

Use the [OAuth 2.0 client credentials grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4)
for service-to-service authentication in PHP when a confidential worker
acts on its own behalf. `DirectClient::getClientCredentialsToken` needs
a client ID, a client credential and a token endpoint. Pass `null` for
the pending browser requests and redirect URI.

This in-process issuer supports `reports:read`. Test a request for that
scope and another for `reports:write`, which the issuer does not support.
In an empty directory with 64-bit PHP 8.4 and Composer, run
`composer require udibo/oauth2:^0.11 nyholm/psr7:^1.8`.
Save the code as `service.php` and run
`php -d zend.assertions=1 service.php`.

```php
<?php
require_once 'vendor/autoload.php';

use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\{ClientRegistration, ErrorCode, GrantType, OAuth2Error, Scope, Secret};
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());

$secret = Secret::randomToken();
$app = new ClientRegistration('reports', [GrantType::ClientCredentials]);
$issuer = new MemoryAuthorizationServer(
    $factory, $clock, 'https://issuer.example',
    clients: [[$app, $secret]], scopes: new Scope('reports:read'),
);
$client = new DirectClient(
    new ClientHttp($issuer->transport, $factory, $factory),
    $clock, null,
    $issuer->transport->issuer, 'reports', null, $secret,
);
$tokens = $client->getClientCredentialsToken(new Scope('reports:read'));
assert($tokens->scope === 'reports:read');

try {
    $client->getClientCredentialsToken(new Scope('reports:write'));
    throw new LogicException('Unexpected write grant');
} catch (OAuth2Error $error) {
    assert($error->upstream && $error->error === ErrorCode::InvalidScope);
}
echo "Read granted. Write refused.\n";
```

Expect `Read granted. Write refused.` The second call must return
`invalid_scope`. This checks the issuer's scope vocabulary. If your
issuer also supports write, enforce the narrower grant for this worker
and test that policy separately.

The fixture generates a temporary credential. For a deployed service,
load the credential from secret storage and [require the right scope
at the API](protect-an-api.md). Use [authorization code with PKCE](add-sign-in.md)
for browser sign-in.

Keep S256 PKCE enabled. Public clients always need a challenge. Setting
`requirePkce: false` allows a confidential client to omit it only with
a signed ID token. Configure signing keys, request and grant `openid`,
and send a fresh nonce at authorization. Save the nonce in the browser's
session. Authenticate the client at redemption, then verify the ID token
and compare its nonce with the saved value before using any tokens.

## Bind a code to a DPoP key

When the server has a DPoP verifier, send one `dpop_jkt` alongside PKCE
at `/authorize`. Use the unpadded base64url SHA-256 JWK thumbprint of the
public key. A malformed or repeated value gives `invalid_request`. Sign the
token request's DPoP proof with the same key. A missing proof or different
key gives `invalid_grant`. A token form parameter cannot supply the binding.

The memory and PDO stores preserve `AuthorizationCode::$dpopJkt` without a
migration. Custom stores must return it unchanged on both save and lookup.
The server checks both before returning the code. Use
`DpopAuthorizationCodeContract` to test a custom store.
