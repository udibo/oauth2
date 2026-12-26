# Add external sign-in

Register an HTTPS callback with your provider. Use the matching
GoogleProvider, AppleProvider, MicrosoftProvider, GithubProvider or
DiscordProvider configuration or configure OidcProvider for another trusted
issuer. Keep provider credentials server-side.
Restrict outbound requests to trusted destinations
and configure deadlines.

1. Create ExternalAuthFlow with the provider and application clock.
   Call start with the registered callback URI. Keep the transient state
   encrypted and bound to this browser. Redirect to the returned URL.
2. Atomically take the transient state on return. Pass the original query
   string to finish. Form decoding that replaces duplicate values loses
   information the verifier needs.
3. [Resolve the profile to an account](social-sign-in.md#resolve-the-profile-to-an-account).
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

## Sign in with Microsoft

Choose who can sign in to your application in Microsoft’s global cloud.
National clouds are unsupported.

- `common` accepts work, school and personal accounts.
- `organizations` accepts work and school accounts only.
- A directory GUID such as `72f988bf-86f1-41af-91ab-2d7cd011db47` restricts
  sign-in to that Microsoft Entra directory.

In Microsoft Entra, open **App registrations** and choose supported account
types that match `audience`. Register the exact callback URL (for example,
`https://example.com/auth/microsoft/callback`) as a **Web** redirect URI. Use
the application (client) ID and the client secret’s **value**. The secret ID
will not work. Store the value on the server and replace it before it expires.

In the Composer project above, save this as `microsoft.php` and run `php -d
zend.assertions=1 microsoft.php`. The test uses an in-memory transport and
exits silently. Supply your server’s network transport and clock in production.
The example uses disposable credentials and makes no network requests.

```php
<?php
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Identity\MicrosoftProvider;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\{ManualClock, MemoryAuthorizationServer};

require_once 'vendor/autoload.php';

$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable());
$fixture = new MemoryAuthorizationServer($factory, $clock);
$provider = new MicrosoftProvider(
    'common', 'demo-web', new ClientHttp($fixture->transport, $factory, $factory),
    $clock, Secret::randomToken(),
);
assert($provider->id() === 'microsoft');
assert($provider->usesPkce() && $provider->usesNonce());
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `emailVerified` stays false even when
`xms_edov` is true. A directory administrator can supply someone else’s
address. Domain verification does not prove control of that mailbox.

## Resolve the profile to an account

Keep a unique key on `(provider, subject)`. Look up that pair first.

1. If it matches, sign in the linked user, even if their email changed.
2. If neither the pair nor the email matches, you can create a new account
   and store the pair if you allow sign-up. Keep unverified addresses unverified.
3. If only the email matches, link automatically only when **both** the
   provider and the local account have verified the address. Microsoft never
   meets this condition. Otherwise refuse the sign-in and ask the account
   owner to sign in with their existing method and link from settings.

Require a fresh authenticated session and a same-origin `POST` for manual
linking. Notify the owner when a method is added. Complete any required MFA
before starting the session.
