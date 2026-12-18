# Host an authorization server for your application

Run the [service account example](../../examples/app-with-own-auth/index.php)
to issue a credential and verify it at an API in the same process.
The reports client can use only the client credentials grant. The server
permits reports:read and the API requires it.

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

## Add interactive authorization

Register the exact redirect URI. Provide AuthorizationCodeGrant with
one-time code storage, a callback to resolve the signed-in account and
a consent decision. Verify PKCE and bind sign-in to the pending request.
Require a fresh session or explicit consent when the request calls for
it. Add [account login](add-login.md) before enabling browser sign-in.

Run the [store contracts](testing.md) before deploying custom storage.

## Preview callbacks

Prefer exact callback registrations. When a preview deployment needs a
wildcard, create a PublicSuffixList and check the proposed URL with
RedirectUri::checkPattern before saving it. Reject any violation. Supply
the same list as the isPublicSuffix argument to ServerServices. The
server otherwise ignores wildcard registrations. Restrict preview hosts
to a parent domain you control and keep the registered path fixed.

## Exercise the machine grant

This fixture registers a confidential reporting service and sends a
request through the server with a single scope. The transport stays
in process. Keep production client credentials in secret storage.

```php
<?php
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\{ClientRegistration, GrantType, Scope, Secret};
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
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer->transport->issuer, 'reports', 'https://app.example/callback', $secret,
);
$tokens = $client->getClientCredentialsToken(new Scope('reports:read'));
assert($tokens->scope === 'reports:read');
```
