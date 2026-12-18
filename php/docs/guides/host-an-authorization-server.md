# Host an authorization server for your application

Run the [service account example](../../examples/app-with-own-auth/index.php)
to issue a credential and verify it at an API in the same process.
The reports client can use only the client credentials grant. The server
permits reports:read and the API requires it. Follow the
[quickstart command](../quickstart.md#issue-tokens) to check that the
API sees the service account without a signed-in user.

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

Use the [OAuth 2.0 client credentials grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4)
for service-to-service authentication in PHP when a confidential worker
acts on its own behalf. `DirectClient::getClientCredentialsToken` needs
a client ID, a client credential and a token endpoint. Pass `null` for
the pending browser requests and redirect URI.

This in-process issuer supports `reports:read`. Test a request for that
scope and another for `reports:write`, which the issuer does not support.
In an empty directory with 64-bit PHP 8.4 and Composer, run
`composer require udibo/oauth2:^0.1 nyholm/psr7:^1.8`.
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
