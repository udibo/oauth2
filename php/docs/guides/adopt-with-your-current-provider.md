# Keep your existing provider

Start at the API boundary. Record the exact issuer, accepted audience,
access token format, algorithms and required scopes. Test a protected
route using [ResourceServer](protect-an-api.md). Verify refusal of an
expired token, an unrelated audience and a token without the required
scope before switching traffic.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

For interactive login, register the callback and use
[DirectClient](add-sign-in.md) against the same issuer. Check issuer and
subject together when mapping users. Keep existing account identifiers
stable. A provider email address may change.

Roll out one application at a time. Compare status, challenge and
permission results on test accounts. Leave the original registration
available during rollback. Keep sessions associated with their issuer
and require a fresh sign-in when changing it.

If your application owns passwords, see [password migration](migrate-passwords.md).
For hosted sign-in, follow [Use Udibo](use-udibo.md).

## Check discovery before switching traffic

First run this against an in-process issuer. For the staging check, use
your application's PSR-18 transport and configured issuer. Compare the
returned endpoints with the provider's published metadata.

In an empty folder, run `composer require udibo/oauth2 nyholm/psr7`. Save the following
as `issuer.php` and run `php -d zend.assertions=1 issuer.php`.

```php
<?php
require_once 'vendor/autoload.php';
use Udibo\OAuth2\Client\{ClientHttp, DirectClient};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());

$issuer = 'https://issuer.example';
$fixture = new MemoryAuthorizationServer($factory, $clock, $issuer);
$client = new DirectClient(
    new ClientHttp($fixture->transport, $factory, $factory),
    $clock, new MemoryAuthRequestStorage($clock),
    $issuer, 'web', 'https://app.example/callback',
);
$metadata = $client->discover();
assert($metadata->issuer === $issuer);
assert(str_starts_with($metadata->token_endpoint, $issuer . '/'));
```
