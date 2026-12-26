# Add external sign-in

Register an HTTPS callback with your provider. Use the matching
GoogleProvider, AppleProvider, GithubProvider or DiscordProvider configuration
or configure OidcProvider for another trusted issuer. Keep provider
credentials server-side. Restrict outbound requests to trusted destinations
and configure deadlines.

1. Create ExternalAuthFlow with the provider and application clock.
   Call start with the registered callback URI. Keep the transient state
   encrypted and bound to this browser. Redirect to the returned URL.
2. Atomically take the transient state on return. Pass the original query
   string to finish. Form decoding that replaces duplicate values loses
   information the verifier needs.
3. Resolve an account by the stable provider identity. Require an
   authenticated local session and explicit confirmation before linking
   an existing account. Matching email text alone is insufficient.
4. Complete local MFA and rotate the session. On refusal, discard the
   pending flow and let the user start again.

OIDC providers verify the ID token signature and require matching subjects
when using UserInfo. Keep the issuer, callback and trusted keys under
application control. Supply shared discovery and JWKS caches in worker
deployments. See [adopting an issuer](adopt-with-your-current-provider.md).

## Check the provider configuration offline

This test uses a disposable secret and a local transport to inspect the
provider defaults without contacting Google. Supply a real client ID,
secret and a network transport when you wire the provider into your app.

With 64-bit PHP 8.4, install the library and a PSR-7 implementation in
an empty directory with `composer require udibo/oauth2:^0.3 nyholm/psr7:^1.8`.
Save the code as `provider.php` and run `php -d zend.assertions=1 provider.php`.
The test exits silently if the Google preset uses PKCE and a nonce and
includes `openid` in its default scopes.

```php
<?php
use Udibo\OAuth2\Identity\GoogleProvider;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Secret;
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

require_once 'vendor/autoload.php';

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());

$fixture = new MemoryAuthorizationServer($factory, $clock);
$provider = GoogleProvider::create(
    'test-client', Secret::randomToken(),
    new ClientHttp($fixture->transport, $factory, $factory), $clock,
);
assert($provider->usesPkce());
assert($provider->usesNonce());
assert(in_array('openid', $provider->defaultScopes(), true));
```
