# Run a local identity provider

Use the development command for interactive browser tests. For isolated
tests, the [in-process issuer](testing.md) needs no listening socket.

1. In the project where you installed `udibo/oauth2`, run
   `composer require --dev react/http nyholm/psr7`. If you already installed
   `nyholm/psr7` for the quickstart, run `composer require --dev react/http`.
2. Supply a fresh, high-entropy IDP_ADMIN_TOKEN through your process
   environment. Keep it out of command history. Use only test credentials.
3. Start the local server with `vendor/bin/udibo-oauth2 idp dev`.
   From a source checkout, run `php bin/udibo-oauth2 idp dev` in `php/`.
   Its default address is 127.0.0.1 on port 9000. Keep the loopback binding.
4. Configure the application to use the issuer printed at startup. Match
   the callback URL exactly, including port and path. Use the config file
   option for repeatable application registrations.
5. Stop the process and remove its test credentials when finished.

Use S256 PKCE for every client. Public clients need PKCE even with
`"requirePKCE": false`. Under that setting, only a confidential client can
[omit the challenge](https://github.com/udibo/oauth2/blob/main/docs/upgrades/authorization-code.md).
It must request and receive `openid`, send a fresh nonce, authenticate at
redemption and verify the nonce in the signed ID token before using any tokens.

The command is intended only for development. For a deployed application,
[connect to your provider](adopt-with-your-current-provider.md) or
[configure the server](host-an-authorization-server.md).

## Check the issuer URL in a test

The in-process transport lets CI read the discovery document using the
same loopback issuer without starting another server.

```php
<?php
require_once 'vendor/autoload.php';

use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());

$issuer = 'http://127.0.0.1:9000';
$fixture = new MemoryAuthorizationServer($factory, $clock, $issuer);
$request = $factory->createRequest('GET', $issuer . '/.well-known/oauth-authorization-server');
$response = $fixture->transport->sendRequest($request);
assert($response->getStatusCode() === 200);
assert(json_decode((string) $response->getBody(), flags: JSON_THROW_ON_ERROR)->issuer === $issuer);
```
