# Configure local, preview, and production environments

> **Every language.** This page applies to the TypeScript and Rust
> implementations alike. It names things the TypeScript way: types keep the
> same names in Rust, methods and options use the same words in snake_case
> (`replaceCredential` is `replace_credential`), an option TypeScript takes in
> milliseconds (`maxAgeMs`) takes a `Duration` in Rust, and a contract suite
> `runXContractTests` is the macro `run_x_contract_tests!`.
> [`rust/EXPORTS.md`](../rust/EXPORTS.md) maps every TypeScript export to its
> Rust path. Where the languages differ, the page says so.

This guide applies when your app delegates sign-in to Udibo or another
OAuth2/OIDC server. Use the same integration code with different configuration
for each environment. For the values an application registration in Udibo
provides, see [Use Udibo's identity service](../typescript/docs/guides/use-udibo.md) (TypeScript; [Rust](../rust/docs/guides/use-udibo.md)).

## Keep these values together

| Setting                      | Example                                 | Where it belongs                                        |
| ---------------------------- | --------------------------------------- | ------------------------------------------------------- |
| Issuer                       | `https://auth.example.com`              | Backend configuration; copy the issuer exactly          |
| App origin                   | `https://app.example.com`               | Configured public origin, not arbitrary request headers |
| Callback                     | `https://app.example.com/auth/callback` | Client registration and `DirectClient.redirectUri`      |
| Client ID and secret         | Registration-specific values            | Backend secret/configuration store                      |
| Requested scopes             | `openid profile read`                   | Scopes allowed by that registration                     |
| Pending-login encryption key | A generated secret                      | Shared by instances in this environment                 |
| Session store                | Your application's persistent store     | Shared by instances serving this application            |

Keep production credentials and data separate from development and previews. The
issuer's actual registration policy determines which callback URLs and scopes it
accepts; the package does not define a hosted-service management API.

## Settings for existing providers

Start with the issuer from discovery, an exact callback URI and the
authorization code flow with S256 PKCE. Test with a separate registration.
For a confidential client, keep the secret on the backend.

- **Keycloak 26.8.4.** For a refresh token that changes on each use, enable
  **Revoke Refresh Token** in the realm's token settings and set
  **Refresh Token Max Reuse** to zero. If introspection says `active: false`
  for a freshly issued access token, check the realm events. When the
  introspecting client is missing from the audience, add an **Audience**
  protocol mapper to the requesting client's dedicated scope. Set **Included
  Client Audience** to the API's client ID and include it in the access token.
  Check the resulting `aud` before retrying.
- **node-oidc-provider 9.16.4.** Register `refresh_token` alongside
  `authorization_code`, request `openid offline_access` with `prompt=consent`
  and set `rotateRefreshToken: true` for rotation on every exchange. Enable
  `features.introspection.enabled` if the API checks opaque tokens by
  introspection. Restrict `features.introspection.allowedPolicy` to authorized
  callers. Register the application's `post_logout_redirect_uris`.
- **Dex 2.46.1.** Request `offline_access` for refresh. With sessions off,
  refresh can stall on SQLite or memory storage. Dex
  [asks for the user's identity while it is still updating the token](https://github.com/dexidp/dex/blob/v2.46.1/server/tokens/refresh_store.go#L196),
  and that step [reads storage again](https://github.com/dexidp/dex/blob/v2.46.1/server/grants/refresh.go#L247).
  [SQLite](https://github.com/dexidp/dex/blob/v2.46.1/storage/sql/sqlite.go#L37-L39) and
  [memory](https://github.com/dexidp/dex/blob/v2.46.1/storage/memory/memory.go#L70-L74) allow one
  operation at a time, so neither finishes. Use PostgreSQL, or enable
  sessions with the experimental `DEX_SESSIONS_ENABLED=true` flag. Dex then
  refreshes from the claims it saved at the last sign-in without contacting
  the upstream provider, so upstream changes wait for the next sign-in.
  Users who signed in before you enabled sessions must sign in again.
  For server sign-out, enable sessions and register
  `postLogoutRedirectURIs` on the client. Check that discovery now advertises
  `end_session_endpoint`. Without it, clearing the app's tokens alone cannot
  end a provider session.
- **Ory Hydra 26.2.0.** Allow and request `offline_access` for refresh.
  Copy the issuer including its trailing slash. For opaque tokens, configure
  the API with the private admin endpoint `/admin/oauth2/introspect`.
  Keep it on a protected network. Never expose the admin API to browsers
  or use the admin URL as the issuer.
- **authentik 2026.11.1.** Use the application issuer including its
  trailing slash. Register both redirect URLs and select a signing
  certificate. Enable the authorization code and refresh token grants,
  include the `offline_access` scope mapping and request that scope.
  Set the refresh token threshold to `seconds=0` to rotate on every use.
  The [introspection endpoint](https://github.com/goauthentik/authentik/blob/version/2026.11.1/authentik/providers/oauth2/views/introspection.py#L46-L85)
  accepts access and refresh tokens and does not add `token_type`, so the
  API reader cannot tell them apart and rejects the response. The
  [signed access token](https://github.com/goauthentik/authentik/blob/version/2026.11.1/authentik/providers/oauth2/id_token.py#L174-L182)
  names the client in `azp`. By default it has neither the `client_id` claim
  nor the `at+jwt` type that the RFC 9068 reader requires.
- **Authelia 4.39.28.** Get UserInfo from the OpenID configuration. The
  OAuth metadata [omits it](https://github.com/authelia/authelia/blob/v4.39.28/internal/oidc/provider.go#L42-L74). The local test used `/api/oidc/userinfo` with
  Java's `endpoint("userinfo_endpoint", url)` and Go's `UserInfoEndpoint`.
  In TypeScript use explicit `endpoints` from the trusted OpenID document,
  including `userInfo` and `jwks`, and pin `expectedIssuer` to the configured
  issuer. Check that the document's issuer matches before using the URLs.
  Request `offline_access` for rotating refresh tokens. Authelia
  [does not support](https://www.authelia.com/integration/openid-connect/introduction/#support-chart)
  RP-initiated logout, so it has no end-session URL.

  For the API, configure `access_token_signed_response_alg: RS256` and
  include the API identifier in the registered client's `audience` list.
  Send that identifier as the `audience` parameter in the authorization
  request too. Use the JWKS reader with the same issuer and API audience.
  [Introspection](https://github.com/authelia/oauth2-provider/blob/v0.3.2/introspection_response_writer.go#L209-L281)
  omits `token_type`, an optional field in RFC 7662 §2.2
  that the introspection reader requires to distinguish access tokens
  from refresh tokens.
- **ZITADEL 4.23.2.** Register the callback and post-logout URLs, allow
  the authorization code and refresh token grants, and request
  `offline_access`. The tested project returned multiple ID-token
  audiences. Check that every audience is trusted (OpenID Connect Core
  §3.1.3.7). Java and Go default to a single audience.

  If you trust all the listed audiences, use the same policy when
  verifying the ID token and fetching UserInfo. In Java pass
  `IdTokenAudiencePolicy.CONDITIONAL_AUTHORIZED_PARTY` as the final
  argument to both `verifyIdToken(token, nonce, policy)` and
  `userInfo(token, nonce, policy)`. In Go pass
  `oauth2.ConditionalAuthorizedParty` to both
  `VerifyIDTokenWithAudiencePolicy(ctx, token, nonce, policy)` and
  `UserInfoWithAudiencePolicy(ctx, token, nonce, policy)`.

  For multiple audiences, the client ID must appear in `aud` and match
  `azp`. UserInfo rejects the policy that ignores `azp`. Keep passing the
  original nonce if the authorization request included one.

For a rotation test, sign in, publish the next public key, then switch
signing keys while the application stays running. Keep the previous key
available until the tokens it signed expire. Verify that the next ID token
has a different `kid` and that its subject still matches UserInfo. The
TypeScript client limits JWKS fetches for unfamiliar key IDs to one every
30 seconds. Allow that interval after the initial fetch before trying the
new key. See [Change signing algorithms](change-signing-algorithms.md).

## Local development

Use a separate development registration, or the
[local identity provider](../typescript/docs/guides/run-a-local-identity-provider.md) (TypeScript; [Rust](../rust/docs/guides/run-a-local-identity-provider.md); [Python](../python/docs/guides/run-a-local-identity-provider.md)). Register the
precise callback your browser will use, including the port.

For a local HTTP app only, set the BFF's session cookie and its pending-login
cookie factory to `secure: false`. Restore HTTPS defaults for deployed apps.
`localhost` and `127.0.0.1` are different hosts; use one consistently in the app
origin, registered callback, and browser address bar. In TypeScript:

```ts
import {
  EncryptedCookieAuthRequestStorage,
  HonoBff,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";
import type { DirectClient } from "@udibo/oauth2/client";

declare const client: DirectClient;
declare const localDevelopmentSecret: string;

const bff = new HonoBff({
  client,
  cookie: { secure: false },
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new EncryptedCookieAuthRequestStorage({
    secret: localDevelopmentSecret,
    cookie: { secure: false },
  }),
});
```

In Rust:

```rust
use std::sync::Arc;

use udibo_oauth2::bff::{
    Bff, BffCookieOptions, CookieOptions, EncryptedCookieAuthRequestStorage, MemorySessionStore,
};
use udibo_oauth2::client::DirectClient;
use udibo_oauth2_axum::bff::tokio_spawn;

fn local_bff(client: DirectClient, local_development_secret: &str) -> Result<Bff, Box<dyn std::error::Error>> {
    let insecure = CookieOptions::default().with_secure(Some(false));
    let pending = EncryptedCookieAuthRequestStorage::builder(local_development_secret)
        .cookie(insecure.clone())
        .build()?;
    let bff = Bff::builder(Arc::new(client), Arc::new(MemorySessionStore::new()), Arc::new(pending))
        .spawn(tokio_spawn())
        .cookie(BffCookieOptions::default().with_cookie(insecure))
        .build()?;
    Ok(bff)
}
# fn main() {}
```

In Python:

<!-- prelude
from typing import cast
from udibo.oauth2.client import DirectClient
client = cast("DirectClient", None)
local_development_secret = cast("str", None)
-->
```python no_run
from udibo.oauth2.bff import (
    Bff,
    BffCookieOptions,
    CookieOptions,
    EncryptedCookieAuthRequestStorage,
    MemorySessionStore,
)

bff = Bff(
    client=client,
    cookie=BffCookieOptions(secure=False),
    session_store=MemorySessionStore(),
    auth_request_storage=EncryptedCookieAuthRequestStorage(
        secret=local_development_secret, cookie=CookieOptions(secure=False)
    ),
)
```

In Java:

```java
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.BffCookieOptions;
import com.udibo.oauth2.bff.CookieOptions;
import com.udibo.oauth2.bff.EncryptedCookieAuthRequestStorage;
import com.udibo.oauth2.bff.MemorySessionStore;

final class LocalBff {
  static Bff localBff(DirectClient client, Secret localDevelopmentSecret) {
    CookieOptions insecure = CookieOptions.DEFAULTS.withSecure(false);
    EncryptedCookieAuthRequestStorage pending =
        EncryptedCookieAuthRequestStorage.builder(localDevelopmentSecret).cookie(insecure).build();
    return Bff.builder(client, MemorySessionStore.create(), pending)
        .cookie(BffCookieOptions.DEFAULTS.withCookie(insecure))
        .build();
  }

  private LocalBff() {}
}
```

In C#:

```csharp
using var local = new HttpClient(new HttpClientHandler
{
    AllowAutoRedirect = false, UseCookies = false, UseProxy = false
});
var app = new Bff(new()
{
    Origin = new("http://127.0.0.1:3000"),
    Issuer = new("http://127.0.0.1:9000"),
    ClientId = "notes",
    Cookie = new() { Secure = false },
    Sessions = new MemorySessionStore(),
    Pending = new MemoryAuthRequestStorage(shared: true),
    TrustedHttpClient = local, AllowInsecureEndpoints = true
});
```

In Ruby:

```ruby
require "udibo/oauth2"

def local_notes_app
  Udibo::OAuth2::Bff.new(
    origin: "http://127.0.0.1:3000",
    issuer: "http://127.0.0.1:9000",
    client_id: "notes",
    session_store: Udibo::OAuth2::MemorySessionStore.new,
    transport: Udibo::OAuth2::NetHttpTransport.new(allow_private_network: true),
    secure: false, allow_insecure_endpoints: true
  )
end

local_notes_app
```

In C# the local HTTP setting and the injected transport are independent. Only
use this transport with a trusted development issuer. Omit both overrides in
production.

Register the Ruby callback as `http://127.0.0.1:3000/auth/callback` on the
local issuer. Restrict the transport with private network access to this
development configuration.

In PHP:

```php
<?php
use Udibo\OAuth2\Bff\{Bff,EncryptedCookieAuthRequestStorage,MemorySessionStore};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Secret;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\{ResponseFactoryInterface,StreamFactoryInterface};

$localBff = static function (
    ClientHttp $http,
    ClockInterface $clock,
    ResponseFactoryInterface&StreamFactoryInterface $factory,
    #[SensitiveParameter] Secret $developmentKey,
): Bff {
    $origin = 'http://localhost:8080';
    return new Bff(
        $origin, 'http://localhost:9000', 'local-app', $http, $clock,
        $factory, $factory,
        new EncryptedCookieAuthRequestStorage($developmentKey, $origin, $clock),
        new MemorySessionStore($clock),
        secure: false,
    );
};
```

Each snippet keeps sessions in a `MemorySessionStore` and is local-only. It
deliberately leaves state, PKCE, and CSRF protection enabled.

## Production

Use a stable HTTPS app origin and an exact registered HTTPS callback. Configure
the public origin explicitly when your reverse proxy uses internal HTTP to reach
the application. Trust forwarded host/scheme headers only when your deployment
validates them at a known proxy boundary.

Use persistent sessions and pending-login storage that survives process restarts
and works across replicas. An encrypted pending-login cookie is one option;
`MemoryAuthRequestStorageFactory` requires the same process for login and
callback. See
[choosing the BFF's stores](production-deployment.md#choosing-the-bffs-stores).

## Preview deployments

Choose one policy for previews:

1. **Skip real sign-in.** Use isolated fixtures for UI tests; do not expose
   production data or accept test sessions on production routes.
2. **Use a stable preview origin.** Register one HTTPS callback and route the
   preview environment through it.
3. **Register each preview callback explicitly.** Automate this only through
   your identity provider's documented administration interface. Keep those
   credentials out of untrusted pull-request jobs and remove expired previews.

A preview URL changing on every deployment does not relax callback matching. Do
not accept a callback origin from a query parameter or request header.

For an app hosting its own authorization server, wildcard redirects are an
optional advanced registration feature. They require `isPublicSuffix` and a
narrow application-owned hostname pattern; they are unnecessary for the normal
exact-callback setup. See
[redirect policy](production-deployment.md#redirect-uri-policy-in-production).

## Verify each environment

- Sign in using the registered callback in the same browser that started login.
- Confirm cookies are present on both the callback and later application calls.
- Repeat with login and callback reaching different application instances.
- Verify production does not accept a development credential or callback.
- Test logout, expired sessions, and a rejected refresh token.
- Check that logs contain error codes and request IDs, without tokens, cookies,
  authorization codes, client secrets, or pending-login records.
