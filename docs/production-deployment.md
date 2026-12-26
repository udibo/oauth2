# Deploy an OAuth client or authorization server

If a login starts on one instance and fails on another, check where you
store the pending sign-in. The callback needs the original state and PKCE
verifier even if the first process has stopped.
[Trace one login across two instances](#trace-one-login-across-two-instances) before rollout.

If Udibo hosts sign-in, you operate the client, backend for frontend (BFF),
sessions and API. If your app hosts its own authorization server, you also
operate its credential, code, token and signing-key storage. This guide uses
TypeScript names for shared concepts. See the [Rust export map](../rust/EXPORTS.md)
or [choose your language](README.md#choose-your-language) for the API you use.

## Choose the integration boundary

| Responsibility                                          | App using Udibo     | App hosting authorization                  |
| ------------------------------------------------------- | ------------------- | ------------------------------------------ |
| Callback and application sessions                       | Your app            | Your app                                   |
| API token validation and record-level access            | Your app            | Your app                                   |
| Login, password reset, MFA, and email delivery          | Hosted sign-in flow | Your app's configured identity flows       |
| Registered clients, authorization codes, token issuance | Identity service    | Your authorization server                  |
| Token signing keys                                      | Identity service    | Your authorization server, if issuing JWTs |

Udibo's hosted-service setup is described in use Udibo
([TypeScript](../typescript/docs/guides/use-udibo.md),
[Rust](../rust/docs/guides/use-udibo.md)). The rest
of this guide documents package integration, not hosted-service administration.

## The multi-instance rule

State needed by two requests must be available to either request's process. A
local example can keep it in memory; a deployment with replicas, serverless
isolates, or restarts needs shared persistence or an appropriate encrypted
cookie.

| State                        | Public contract                                    | Requirement                                                                                                                               |
| ---------------------------- | -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| BFF session                  | `SessionStore`                                     | Enforce expiry and revocation; stateful `update` must never recreate a missing session                                                    |
| Pending browser login        | `AuthRequestStorage` / `AuthRequestStorageFactory` | Preserve state and PKCE verifier across redirects; bind completion to the initiating browser; atomic single-use `take` of a shared record |
| Authorization codes          | `AuthorizationCodeService`                | Atomic single-use consumption, expiry, client and redirect binding                                                                        |
| Tokens                       | `TokenStore`                            | Protect stored token material; atomic revocation/rotation claims                                                                          |
| App credentials              | `IdentityUserStore`                                | Persist the complete credential, including `params`; unique identifiers                                                                   |
| Reset and verification links | `TokenFlowStore`                                   | Expiring, single-use records; implement invalidation capabilities your app needs                                                          |
| Email codes                  | `OtpStore`                                         | Atomic attempt increments; boolean `consume` that retires the pair's older codes; protect low-entropy code hashes                                                          |
| MFA                          | `MfaStore`                                         | Protect TOTP secrets; atomically consume recovery codes                                                                                   |
| Rate limits and lockout      | `RateLimitStore` / `LockoutStore`                  | Shared counters and expiry across instances                                                                                               |
| Shared discovery documents  | `DiscoveryCache`                                   | Never keep a failed load; when overlapping misses share one load, every waiting caller gets its outcome, error included                    |

Run the appropriate contract suite against your actual adapter: TypeScript's
are in `@udibo/oauth2/testing/contract` and `@udibo/oauth2/hono/bff/testing`,
Rust's in the `udibo-oauth2-testing` crate. Test concurrent
callers against the database implementation, not just an in-memory substitute.

### Trace one login across two instances

Use two backend instances behind the same HTTPS application origin in
staging. Keep the issuer, client registration and callback URL fixed. Use
a test account. Have the load balancer route each step to the indicated
instance, with session affinity off for this trace. Finish before the
first token refresh. If you use encrypted-cookie sessions with rotating
refresh tokens, keep sticky routing for normal traffic and test refresh
separately with that routing in place.

| Request | Instance | What a passing check shows |
| --- | --- | --- |
| Start sign-in | A | The browser leaves for the expected issuer. The app has saved the pending authorization. |
| Return to the registered callback in the same browser | B | B verifies the pending state, exchanges the code with the matching PKCE verifier and establishes the session. |
| Load a signed-in page after restarting A | A | A recognizes the session created by B and returns the test account's page. |
| Sign out of the application | B | B clears the session cookie. With a shared server-side session store, it also invalidates the stored session. |
| Request a protected page in the same browser | A | The application requires a new sign-in. Check the initial response before following redirects to an issuer that may still have its own session. |

If the callback alone fails, inspect pending-request storage and its cookie
settings. If only the next page fails, inspect session storage and key
configuration. [Choose stores for both steps](#choosing-the-bffs-stores).
A successful browser sign-out by itself says nothing about revocation of
a copied encrypted cookie. Use server-side state when immediate revocation
is a requirement.

Record the instance, step and outcome. Keep callback URLs with parameters,
cookies, codes and token values out of the trace.

## Configuration inventory

Keep public app origin, issuer, registered callback URLs, client credentials,
requested scopes, session lifetimes, and storage configuration in deployment
configuration. Validate required values at startup. Do not silently fall back to
demo secrets or localhost URLs in production.

For an app-owned issuer, pass the configured `services` and `issuer`. Do not derive the issuer or emailed links from an unvalidated `Host`
header.

## Secrets

Store client secrets, cookie encryption keys, signing keys, and mail credentials
in your deployment's secret store. Use different values for each environment.
Keep token responses, cookies, authorization codes, PKCE verifiers, reset links,
and TOTP/recovery secrets out of logs and exception telemetry.

Persist signing and encryption keys across deployments. Generating replacements
at startup breaks existing sessions or token verification on every restart.

## Signing keys and rotation

This section applies only when your app issues OIDC or JWT tokens. Generate
both ES256 and RS256 keys in a private directory. Keep ES256 first so clients
without a preference get the same algorithm as in development. For a client
such as Spring Security, set `idTokenSignedResponseAlg` to `"RS256"` on its
registration. Discovery advertises both algorithms.

With the CLI on your path and `jq` installed, run this Bash command once per
issuer. Use a new file and store the resulting private JWK array as a secret.

```bash
(
  set -eC -o pipefail
  umask 077
  { udibo-oauth2 oidc keygen --alg ES256 && udibo-oauth2 oidc keygen --alg RS256; } |
    jq -es 'select(map(.alg) == ["ES256", "RS256"])' > signing-keys.json
)
```

Check the exit status before using the file. For post-quantum signatures,
choose `--alg ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (see
[change signing algorithms](change-signing-algorithms.md)). Rotate each
algorithm's key on its own: the current list holds one key per algorithm and
`previous` holds the retired ones.

Use `RotatingSigningKeyProvider` to publish the previous public key while
signing new tokens with a new key. It takes the `current` keys, one per
algorithm with the default first, and the `previous` ones; import each JWK
with `importSigningKeyJwk` in TypeScript or `SigningKey::from_jwk` in Rust.

`oidc rotate` does the generate-and-promote step on a key set file. It reads
one private JWK (as `oidc keygen` prints it), a list of current keys, or a
`{ "current": [...], "previous": [...] }` set; replaces the key for `--alg`
(the default key when omitted) with a new one; moves the old key to the front
of `previous`; and writes the set to `--out` with mode 0600, replacing the
file in one step. It refuses an `--out` that is a symlink, a directory or
another file that is not a regular one; pass the path of the file itself or a
new path. It prints no private key material unless you pass `--stdout`. It
also prints the earliest time the old key can be removed: the
`--token-lifetime` you pass plus five minutes, counted from when every
instance signs with the new key. A key without `alg` is read as RS256 when it
is an RSA key and ES256 when it is a P-256 key; add `alg` to any other key.

The rewritten file belongs to the user who ran the command, with mode 0600.
If the old file had another owner, group or mode, for example group read for
the service account that loads the keys, the command says so on stderr;
restore what that service needs. The new set is written to a temporary
`<out>.<random>.tmp` file beside the target first; if the command is killed
before it finishes, delete that file, since it holds private keys.
`udibo-oauth2 oidc rotate --help` lists every option.

On Windows, file modes do not apply: the written file gets its folder's access
list, which can let other local users read it. Run the command in a folder
only you can read, such as one under `%USERPROFILE%`, and re-apply any access
list you set on the file after each rotation.

```sh
udibo-oauth2 oidc rotate --keys signing-keys.json --out signing-keys.json \
  --alg ES256 --token-lifetime 3600
```

Load the written set into the provider: its `current` list becomes the
provider's current keys and its `previous` list the previous ones.

When the removal time has passed, delete the old key from `previous` and
deploy again.

For routine rotation, keep the previous public key available through the longest
outstanding token lifetime and relevant consumer cache windows. Compromise
response may require retiring a key sooner and forcing reauthentication. Offline
JWT validation cannot provide immediate per-token revocation.

To switch which algorithm signs new tokens, add the new key to `current` and
move it first. Tokens signed before the switch keep verifying while their key
stays published. A resource server on `JwksTokenReader` verifies ML-DSA access
tokens with its default `algorithms`, or once you add the ML-DSA level to a
pinned list.

## Stores you provision

Choose the stores required by your enabled flows. A client using Udibo does not
need local password or authorization-code tables. An app hosting password login
needs credential storage and session revocation; email codes additionally need
an `OtpStore`, while reset links and magic links use `TokenFlowStore`.

Automatic password rehash and import upgrades use
`IdentityUserStore.replaceCredential`. It must atomically compare all old
credential fields before writing the replacement. A failed comparison writes
nothing and the password is re-verified against the credential now stored.
Password resets use `resetCredential`, which writes the credential and ends
the user's sessions in one step.

For rotating refresh tokens, implement `rotate` so the claim of the old
credential and the save of its successor are one atomic step, and serialize it
with `revokeFamily`, for example with a lock per family taken first in both;
`runTokenRotationContractTests`, with your store's barrier wired, checks both.
Keep replay tombstones so `getRevokedRefreshToken` can find a replayed token's
family.

Every store's `revoke`, for tokens and for authorization codes, must be an
atomic compare-and-delete that returns `true` only to the caller that removed
the record. `runTokenStoreContractTests` races eight callers on one
refresh token through `revoke`, and
`runAuthorizationCodeServiceContractTests` races eight callers on one code.
Those callers share the test's process, so the suites cannot catch a claim held
in process memory or serialized by a single connection: keep the claim in the
database and run the suites with your production pool size.

For authorization codes, implement `exchangeCode` so the claim of the code and
the save of its token are one atomic step, persist `codeVerifierHash` with
the token, and have `revokeCode` honor the client and the `codeVerifierHash` it
is given; `runCodeExchangeContractTests` and
`runTokenStoreContractTests` check them.

For the device authorization grant, implement `exchangeDeviceCode` so the claim
of an approved device code and the save of its token are one atomic step, so
a save that fails leaves the user's approval unspent.
`runDeviceCodeExchangeContractTests` checks it under concurrent callers, with
`DeviceCodeExchangeBarriers` wired between the claim and the insert. Make
`approve` and `deny` conditional writes on a pending, unexpired record that
never re-create a claimed one; `runDeviceAuthorizationServiceContractTests`
checks them.

Sequential OTP resends invalidate prior codes. Concurrent requests use separate
invalidate/create calls, so that alone does not guarantee one outstanding code.
Serialize issuance for each `(email, purpose)` across instances when your
application requires that policy. Atomic `consume` separately ensures a given
code succeeds once.

## Cookies and sessions

The BFF defaults to Secure, HttpOnly, host-bound cookies and enables CSRF
checks. Keep those settings on HTTPS deployments. The pending authorization
cookie needs to survive the authorization server's redirect back to your app;
use the provided pending-login cookie factory or a correctly scoped app-owned
store.

### Choosing the BFF's stores

The BFF (`HonoBff` in TypeScript, `Bff` or the axum `BffRoutes` in Rust)
requires both `sessionStore` and `authRequestStorage`; it has no
default, so a deployment cannot reach production on a store that only works in
one process. Pick each one by where your requests can land:

| Deployment                                                    | `sessionStore`                                         | `authRequestStorage`                                                  |
| ------------------------------------------------------------- | ------------------------------------------------------ | --------------------------------------------------------------------- |
| One long-lived process, tests, local development              | `MemorySessionStore`                                   | `MemoryAuthRequestStorageFactory`                                     |
| Several instances or serverless isolates, no shared database  | `EncryptedCookieSessionStore`; against an authorization server that rotates refresh tokens it needs sticky routing, since only the instance that ran a refresh answers a pre-refresh cookie with the new session. It keeps an ML-DSA ID token's claims rather than the token, but cannot hold an access token signed with ML-DSA, which does not fit in a cookie | `EncryptedCookieAuthRequestStorage`                                   |
| Several instances that need revocation, listings or back-channel logout | A `SessionStore` over a database or cache every instance shares, implementing `withRefreshLock` | `EncryptedCookieAuthRequestStorage`, or an `AuthRequestStorageFactory` over shared storage |

Give each encrypted-cookie store a secret every instance shares, so any of them
can unseal a cookie another sealed. Never share a secret across apps or
deployments: use a separate secret per store instance (each store you
construct) and per app. Set `keyContext` on both stores as well, to a value
unique to the app such as its client id or origin. In TypeScript:

```ts
import {
  EncryptedCookieAuthRequestStorage,
  EncryptedCookieSessionStore,
} from "@udibo/oauth2/hono/bff";

const keyContext = process.env.OAUTH_CLIENT_ID;
if (!keyContext) throw new Error("OAUTH_CLIENT_ID is not set.");

const sessionStore = new EncryptedCookieSessionStore({
  secret: process.env.SESSION_SECRET!,
  keyContext,
});
const authRequestStorage = new EncryptedCookieAuthRequestStorage({
  secret: process.env.AUTH_REQUEST_SECRET!,
  keyContext,
});
```

In Rust:

```rust
use udibo_oauth2::bff::{EncryptedCookieAuthRequestStorage, EncryptedCookieSessionStore};

type CookieStores = (EncryptedCookieSessionStore, EncryptedCookieAuthRequestStorage);

fn cookie_stores() -> Result<CookieStores, Box<dyn std::error::Error>> {
    let key_context = std::env::var("OAUTH_CLIENT_ID")?;
    let session_store = EncryptedCookieSessionStore::builder(std::env::var("SESSION_SECRET")?)
        .key_context(key_context.clone())
        .build()?;
    let auth_request_storage =
        EncryptedCookieAuthRequestStorage::builder(std::env::var("AUTH_REQUEST_SECRET")?)
            .key_context(key_context)
            .build()?;
    Ok((session_store, auth_request_storage))
}
# fn main() {}
```

In Python:

```python no_run
import os

from udibo.oauth2.bff import EncryptedCookieAuthRequestStorage, EncryptedCookieSessionStore

key_context = os.environ["OAUTH_CLIENT_ID"]
session_store = EncryptedCookieSessionStore(
    secret=os.environ["SESSION_SECRET"], key_context=key_context
)
auth_request_storage = EncryptedCookieAuthRequestStorage(
    secret=os.environ["AUTH_REQUEST_SECRET"], key_context=key_context
)
```

In Java:

```java
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.EncryptedCookieAuthRequestStorage;
import com.udibo.oauth2.bff.EncryptedCookieSessionStore;

final class CookieStores {
  final EncryptedCookieSessionStore sessionStore;
  final EncryptedCookieAuthRequestStorage authRequestStorage;

  CookieStores() {
    String keyContext = required("OAUTH_CLIENT_ID");
    sessionStore =
        EncryptedCookieSessionStore.builder(Secret.of(required("SESSION_SECRET")))
            .keyContext(keyContext)
            .build();
    authRequestStorage =
        EncryptedCookieAuthRequestStorage.builder(Secret.of(required("AUTH_REQUEST_SECRET")))
            .keyContext(keyContext)
            .build();
  }

  private static String required(String name) {
    String value = System.getenv(name);
    if (value == null) {
      throw new IllegalStateException(name + " is not set.");
    }
    return value;
  }
}
```

In C#:

```csharp
// Test stand-ins for two independent values from protected configuration.
var key = Secret.RandomToken();
var binding = Secret.RandomToken();
using var sessions = new EncryptedCookieSessionStore(key, keyContext: "notes-production");
using var pending = new EncryptedCookieAuthRequestStorage(key, keyContext: "notes-production");
var backend = new Bff(new()
{
    Origin = new("https://app.example.org"),
    Issuer = new("https://accounts.example.org"),
    ClientId = "notes", Sessions = sessions, CookiePending = pending,
    SessionBinding = binding
});
```

In Ruby:

```ruby
require "udibo/oauth2"

Udibo::OAuth2::Bff.new(
  origin: "https://app.example.org",
  issuer: "https://accounts.example.org",
  client_id: ENV.fetch("OAUTH_CLIENT_ID"),
  cookie_secret: Udibo::OAuth2::Secret.new(ENV.fetch("SESSION_SECRET"))
)
```

In C# keep both stores alive for the lifetime of the backend. Generate the
cookie key and session binding once per application, each from at least 32
random bytes. Load both from protected configuration on every replica so that a
callback can reach a different instance. Use a transactional server-side store
when requests must share an atomic claim.

The Ruby BFF binds its encrypted cookies to the origin, issuer and client id
and derives separate keys for sessions and pending authorizations. Supply
at least 32 random bytes of secret material through the deployment secret
manager. Use a server-side session store when you need back-channel logout.

In PHP:

```php
<?php
use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Bff\{EncryptedCookieSessionStore,EncryptedCookieAuthRequestStorage};
use Udibo\OAuth2\Secret;

$cookieStores = static function (
    ClockInterface $clock,
    string $clientId,
    #[SensitiveParameter] Secret $sessionKey,
    #[SensitiveParameter] Secret $requestKey,
): array {
    return [
        new EncryptedCookieSessionStore($sessionKey, $clientId, $clock),
        new EncryptedCookieAuthRequestStorage($requestKey, $clientId, $clock),
    ];
};
```

An unset `keyContext` means no binding. In TypeScript, check the value before
passing it: an `undefined` read from a missing environment variable is accepted
silently. In Rust, `std::env::var` fails on a missing variable and `build()`
refuses an empty key context. In Python, `os.environ[...]` raises `KeyError` on
a missing variable and the stores refuse an empty `key_context`. In Java,
`System.getenv` answers `null` for a missing variable, so check it as above;
`build()` refuses an empty key context.

`keyContext` is bound into the key each store derives, so a store opens only
cookies sealed under the same secret and the same context. Without it, nothing
in a sealed cookie binds it to the app that sealed it: two apps that share a
secret can open each other's session cookies, and the second app trusts the
`user` in a session the first one sealed. It is not a secret and does not
replace a secret of the app's own. Every instance of one app passes the same
value, and it applies to every entry of a rotation list. Setting, changing or
removing it stops cookies sealed before from opening, so adding it to a running
app signs its encrypted-cookie sessions out once. One secret given to an app's
session store and its pending-sign-in storage does not let either open the
other's cookies, with or without a `keyContext`, because each derives its own
key from the secret with HKDF-SHA-256 under a label of its own. The memory
stores keep their records in the process
that wrote them: a restart signs everyone out, a session is unknown to every
other instance, and a callback served by another instance fails with an unknown
`state`. An `AuthRequestStorage` that needs no request context, such as one over
your database, is passed as `{ forRequest: () => storage }`; the BFF never falls
back to the `DirectClient`'s own `authRequestStorage`. Such a
store must return every field of the record it was given, with its type,
`maxAge: null` included. The login records the `max_age` the sign-in was started with, and a
store that keeps only the fields it knows makes the callback check against its
own options instead. Check your own stores with `runSessionStoreContractTests`
and `runAuthRequestStorageContractTests` (in TypeScript, from
`@udibo/oauth2/hono/bff/testing` and `@udibo/oauth2/testing/contract`; in Rust,
from `udibo-oauth2-testing`).

Prefer a stateful `SessionStore` when your app needs immediate revocation,
session listings, or backchannel logout. `EncryptedCookieSessionStore` is an
alternative with a different contract: a copied cookie remains usable until
expiry, even after logout clears the original browser's cookie. It also has to
fit the whole session in one cookie of about 4 KB: sessions with ES256-signed
tokens typically fit, and an ID token that would not fit, such as one signed
with ML-DSA, is left out while its claims are kept. An access token signed with
ML-DSA does not fit, and the BFF refuses the write with `SessionCookieTooLargeError` (`SessionCookieTooLarge` in Rust) rather than send a cookie the browser would drop.
Use a stateful `SessionStore` for a client whose tokens are signed with ML-DSA.
See [session limitations](known-limitations.md#bff-sessions).

A shared store should also implement `withRefreshLock` (`RefreshLockStore`), a
lock that lets one instance at a time refresh a session. Without it, parallel
requests for one session that reach different instances near access-token
expiry each spend the refresh token, and against an authorization server that
rotates refresh tokens the user is signed out. `EncryptedCookieSessionStore`
cannot hold such a lock, so with a rotating authorization server a request
still carrying the cookie from before a refresh replays the old token, unless
it reaches the instance that ran the refresh within `rotatedCookieGrace`. See
[session limitations](known-limitations.md#bff-sessions) for
both cases. `runSessionStoreContractTests` checks the lock when a store
implements it.

The lock has to expire when its holder dies, so give each `withRefreshLock`
call a `RefreshLease` and renew it while the refresh runs. The BFF writes and
destroys the session only through the lease, which keeps a holder that stalled
past the expiry from overwriting or ending a session another instance has
since refreshed. Keep the lease on the session record itself, so its
conditional write is one compare-and-set, and never hold a database
transaction open across the refresh: the refresh waits on the authorization
server. `runSessionStoreContractTests` fails a lock store that passes no lease.
Set its `refreshLockNeverExpires: true` option only for a lock no holder can
lose while its refresh runs, such as one held in the single process that runs
every refresh; a holder that hangs then holds that session's refresh until it
settles.

Keep the session lifetime consistent between the store and
the BFF's `sessionMaxAgeMs`. A stateful store's update must reject revoked,
expired, or missing records; a refresh finishing after logout must not insert a
session again.

If you expose a session list, return a separate, non-secret record ID as
`SessionSummary.id`. The BFF's `cookieValue` is a credential and must never
appear in listings, URLs, analytics, or browser-readable session summaries.

## TLS and the reverse proxy

Serve deployed callbacks, token endpoints, and APIs over HTTPS. Configure your
proxy to preserve the external origin in a trusted way and forward the request
headers required by your CSRF policy. Do not trust arbitrary client-supplied
forwarded headers.

Send the public host name to the application, without a trailing dot. The
library's routes refuse a request whose host name ends in a dot, so a proxy
must not forward an upstream name such as `app.svc.cluster.local.` as `Host`.
The answer is `400`, except that the Ruby BFF, which builds URLs from its
configured origin, ignores the request's host.

Generic OIDC connectors rely on direct TLS token exchange for ID-token
integrity. They validate claims but do not verify signatures. Configure trusted
issuers, retain endpoint HTTPS checks, and never use these connectors to accept
ID tokens obtained through unrelated channels. Apple uses separate signature
verification.

## CSRF, CORS, and security headers

Keep the BFF and browser on the same origin where possible. The TypeScript
browser `BffClient` sends the required CSRF header; any other frontend request
must follow the same contract. A frontend route guard changes rendering; it does
not authorize an API request.

The identity routes (`honoIdentityRoutes` in TypeScript, the axum
`IdentityRoutes` in Rust) include a same-origin guard on unsafe requests. Custom
login, social-linking, MFA, session-revocation, and password-change routes must
apply their own authentication and CSRF policy. Bind sensitive actions to the
current authenticated user rather than trusting a submitted user ID.

Configure security headers for your app's content and hosting environment. Do
not log or place reset tokens in third-party analytics URLs. Use a restrictive
referrer policy on pages that receive credentials in URLs.

## Redirect-URI policy in production

Register exact HTTPS callbacks for web applications. Keep local development
registrations separate. Native loopback IP redirects have protocol-specific port
matching; do not treat that exception as a general wildcard.

If your own server accepts wildcard registrations, supply `isPublicSuffix` (from
`@udibo/oauth2/server/public-suffix` in TypeScript, the `public-suffix` feature
in Rust) and constrain patterns to a hostname
namespace your application controls. Shared hosting domains are not an ownership
boundary. Exact callbacks avoid this additional policy surface.

## Rate limiting, lockout, and password policy

`IdentityService` always applies password policy, but rate limiting, account
lockout, and CAPTCHA are opt-in integrations. Construct the protections you
need; `protectionMode: "log-only"` records decisions without enforcing them.
Default deployed configuration should enforce. Wire bot challenges in an
app-owned route using the
[CAPTCHA example](../typescript/docs/guides/add-login.md#captcha-at-the-route-boundary) (TypeScript; [Rust](../rust/docs/guides/add-login.md)); `IdentityService`
does not apply them implicitly.

`DefaultRateLimiter` and `DefaultAccountLockout` require a `store`; neither has a default.
Give each a store over Redis or a database every instance shares, with an
atomic `increment`, so a limit or a lock applies however requests are
balanced. `MemoryRateLimitStore` and `MemoryLockoutStore` are bounded but
per-process: with more than one instance each grants its own attempts, so keep
them to a single process, tests and local development.

Apply IP/request throttling at the route layer as well as identifier-based
limits within identity flows. Rate-limit mail requests and code verification. A
six-digit code has only a million possibilities: storing its hash does not make
a leaked code database resistant to offline guessing.

For password reset, implement `TokenFlowStore.deleteBySubject` to invalidate
outstanding sign-in links, and `TokenFlowStore.replacePending` so a new reset
link replaces the pending ones atomically. Reset also attempts OTP invalidation when the reset
token contains the email. These cleanup operations are best-effort; decide how
your app responds to failures and monitor them. See
[known limitations](known-limitations.md#identity-flows).

## Backups and restore

Back up persistent credentials and MFA records with appropriate access controls.
Keep encryption keys separately protected and rehearse restoration. A restore
can reintroduce sessions or tokens that were revoked after the backup; include
reauthentication or explicit revocation in the recovery procedure.

Apply retention to expired codes, tokens, sessions, and audit events. Retain
rotation tombstones long enough for your chosen replay-detection policy.

## Observability, audit, and health checks

Record request IDs, flow outcomes, authenticated client IDs, and stable error
codes. Avoid logging raw request bodies on credential endpoints. Treat audit
callbacks as observation: a callback whose errors are isolated is not an
enforcement gate. Use the [extension reference](../typescript/docs/extension-points.md) to check
when a callback runs and how failures propagate.

Monitor failed callbacks, refresh rejection, storage errors, email-delivery
failures, and token-validation timeouts. Test recovery from an unavailable
issuer or database without relabeling those failures as bad credentials.

## Before you go live

Complete the [deployment checklist](hardening-checklist.md) against your chosen
integration. Test in the actual proxy, cookie, and storage environment; a local
example passing does not validate production configuration.
