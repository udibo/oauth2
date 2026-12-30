# Changes on the way to 1.0

Use this guide to upgrade from 0.104 or later. It covers changes to
the application API, storage and protocol through 0.139.0. From 0.103 or
earlier, start with the [cross-language standard upgrade](upgrade-to-the-standard.md).

**Upgrade in order**

1. Prepare [authorization code clients](../../docs/upgrades/authorization-code.md)
   and [issuers of signed subjects](../../docs/upgrades/signed-subjects.md)
   before updating servers. Keep a clean working tree and the old lockfile.
   For native PBKDF2 records, check iteration counts against the
   [standalone or mixed reader limit](guides/add-login.md#password-hashing)
   before updating.
2. **Before updating from 0.134.x or earlier**, run the
   [time property rewrite](../upgrades/numeric-units.md). It needs the old
   package declarations in your application and TypeScript 6 next to the
   script. Install the tool in a separate directory. From the application
   root, adjust the config path as needed. Review the file list before
   running the command with `--write`.

   ```sh
   tools=$(mktemp -d)
   npm install --prefix "$tools" --ignore-scripts typescript@6 @udibo/oauth2@0.139.1
   rewrite="$tools/node_modules/@udibo/oauth2/codemods/time-properties.mjs"
   node "$rewrite" tsconfig.json
   node "$rewrite" tsconfig.json --write
   ```

   Review the diff. Keep numeric values and stored keys unchanged. Check
   spreads, dynamic keys and custom projections by hand. For example, map
   the BFF response's `sessionExpiresIn` to `sessionExpiresInSeconds` in memory.

3. If you import `@udibo/oauth2/identity/passkeys`, install
   [the verifier](../upgrades/passkey-dependency.md) first. Upgrade the app's
   dependency, then preview and apply the import renames.

   ```sh
   npm install @udibo/oauth2@0.139.1
   node node_modules/@udibo/oauth2/codemods/migrate-to-1.0.mjs --dry-run src
   node node_modules/@udibo/oauth2/codemods/migrate-to-1.0.mjs src
   ```

4. Check the changes for each release you crossed below. Run the type
   checker and your store contracts, then [test mixed versions and
   rollback](../../docs/upgrades/README.md#3-switch-workers-and-check-rollback)
   before switching workers.

**Changes by release**

| Release | Change |
| --- | --- |
| 0.105.0 | [Error responses carry only the headers the spec allows](#error-responses-carry-only-the-headers-the-spec-allows) |
| 0.106.0 | [Endpoints with a fixed answer ignore an application's error code](#endpoints-with-a-fixed-answer-ignore-an-applications-error-code) |
| 0.106.1 | [The authorization endpoint answers POST](#the-authorization-endpoint-answers-post) |
| 0.107.0 | [The token endpoint builds the ID token before it saves the token](#the-token-endpoint-builds-the-id-token-before-it-saves-the-token) |
| 0.108.0 | [`scopesSupported` refuses scopes outside it](#scopessupported-refuses-scopes-outside-it) |
| 0.110.0 | [Passkey ceremonies refuse cross-origin iframes and small RSA keys](#passkey-ceremonies-refuse-cross-origin-iframes-and-small-rsa-keys) |
| 0.111.0 | [`act` in ID tokens and UserInfo comes only from the token's actor](#act-in-id-tokens-and-userinfo-comes-only-from-the-tokens-actor) |
| 0.112.0 | [Services typed for another client or user fail to compile](#services-typed-for-another-client-or-user-fail-to-compile) |
| 0.113.0 | [Identity seams take plain names](#identity-seams-take-plain-names) |
| 0.113.1 | [Discovery follows redirects only within the issuer's origin](#discovery-follows-redirects-only-within-the-issuers-origin) |
| 0.113.2 | [Code guessing is throttled by default, and request flows are held to the floor](#code-guessing-is-throttled-by-default-and-request-flows-are-held-to-the-floor) |
| 0.113.3 | [Public clients cannot introspect](#public-clients-cannot-introspect) |
| 0.113.4 | [The BFF login hides the provider's error](#the-bff-login-hides-the-providers-error) |
| 0.113.4 | [Client checks that tighten what a session accepts](#client-checks-that-tighten-what-a-session-accepts) |
| 0.113.4 | [The development identity provider reads `IDP_SIGNING_KEY`](#the-development-identity-provider-reads-idp_signing_key) |
| 0.113.5 | [Endpoints answer 405 for a method they do not serve](#endpoints-answer-405-for-a-method-they-do-not-serve) |
| 0.114.0 | [Tokens, codes and secrets are `Secret` values](#tokens-codes-and-secrets-are-secret-values) |
| 0.114.1 | [The development identity provider redirects after logout only for a named client](#the-development-identity-provider-redirects-after-logout-only-for-a-named-client) |
| 0.114.2 | [Signed tokens must use canonical base64url](#signed-tokens-must-use-canonical-base64url) |
| 0.114.3 | [The BFF proxy refuses dot segments](#the-bff-proxy-refuses-dot-segments) |
| 0.114.4 | [Mail flows are throttled by default](#mail-flows-are-throttled-by-default) |
| 0.114.5 | [The BFF proxy refuses control characters and more hidden dot segments](#the-bff-proxy-refuses-control-characters-and-more-hidden-dot-segments) |
| 0.114.5 | [A pinned `max_age=0` refuses an old `auth_time`](#a-pinned-max_age0-refuses-an-old-auth_time) |
| 0.117.0 | [External sign-in verifies ID token signatures](#external-sign-in-verifies-id-token-signatures) |
| 0.117.1 | [External sign-in: stricter ID token and JWKS handling](#external-sign-in-stricter-id-token-and-jwks-handling) |
| 0.118.0 | [Clients and BFFs verify ID token signatures](#clients-and-bffs-verify-id-token-signatures) |
| 0.120.0 | [The generic OAuth 2.0 connector checks its configuration and callbacks more strictly](#the-generic-oauth-20-connector-checks-its-configuration-and-callbacks-more-strictly) |
| 0.120.0 | [GitHub and Discord sign-in check the profile more strictly](#github-and-discord-sign-in-check-the-profile-more-strictly) |
| 0.120.0 | [External sign-in refuses an unsafe callback URI](#external-sign-in-refuses-an-unsafe-callback-uri) |
| 0.121.0 | [Passkey origins must be on the RP ID](#passkey-origins-must-be-on-the-rp-id) |
| 0.121.4 | [An `expires_in` of 0 means the token has expired](#an-expires_in-of-0-means-the-token-has-expired) |
| 0.124.0 | [A loopback redirect URI matches only as written](#a-loopback-redirect-uri-matches-only-as-written) |
| 0.125.0 | Introspection caching is opt-in. Keep it off if revocations must take effect immediately. With large ID tokens, check what fits in an encrypted session cookie. |
| 0.125.1 | Store the sign-in code's `subject` and check it against the issuing account. Request a new code for older account records without it. Count attempts even when no code is active. |
| 0.126.0 | Check [related passkey origins](#passkey-origins-must-be-on-the-rp-id) and [local callbacks](#external-sign-in-refuses-an-unsafe-callback-uri). Budget for the failed sign-in floor on invalid codes and equal password-check work on legacy accounts. |
| 0.127.0 | Remove trailing dots from request hosts before routing. The server now refuses them before calling hooks. Recheck wildcard registrations against the updated Public Suffix List. |
| 0.128.0 | The introspection cache change applies to other ports. TypeScript still uses the opt-in cache from 0.125.0. |
| 0.128.1 | The Express adapter also answers a trailing-dot host with 400. Check forwarded host settings. |
| 0.128.2 | The TypeScript defaults stay at 10 seconds per request and 5 seconds per reader key fetch. |
| 0.129.0 | Hono 5 is supported. Existing Hono 4 apps can stay on 4. |
| 0.130.0 | The Microsoft connector is optional. No migration is needed to keep an existing connector. |
| 0.130.1 | Malformed Hono 4.7 BFF cookies are handled by the adapter. Check your signed-out path. |
| 0.131.0 | With DPoP enabled, persist `AuthorizationCode.dpopJkt` through save and lookup. Redeem bound codes with a proof from the same key. |
| 0.132.0 | Express BFF routes are optional. See [switching to ExpressBff](guides/switch-to-express-bff.md) if you adopt them. |
| 0.133.0 | Ed25519 ID tokens require an explicit EdDSA opt-in. Existing algorithm defaults remain in place. |
| 0.133.1 | Restart pending Discord sign-ins for issuer validation and S256. Handle `invalid_grant` if replay revokes a token before read-back. Retest password verification on Workers. |
| 0.134.0 | Handle rejected subject and actor tokens as `invalid_request`, with `invalid_target` for resource or audience failures. Sign-out can finish without a revocation endpoint. Check ES256 and RS256 if using the development issuer. |
| 0.134.1 | Accept missing optional arrays in discovery. An empty `response_types_supported` stays present. |
| 0.134.2 | Keep logout replay entries through the supplied deadline, which includes 120 seconds of clock tolerance after expiry. |
| 0.134.3 | Send the configured CSRF header on session requests. Permission check errors may include upstream status, code and retry delay. Keep these diagnostics local. |
| 0.135.0 | [Label numeric times](../upgrades/numeric-units.md) and [install the passkey peer if needed](../upgrades/passkey-dependency.md) before updating. |
| 0.135.0 | [Rename Express imports](../upgrades/express-types.md) and [budget for an awaited key refresh](../upgrades/reader-refresh.md). |
| 0.135.0 | [Wrap held session identifiers and TOTP bytes](../upgrades/held-secrets.md). [Persist refresh scope](../upgrades/refresh-scope.md) separately from a narrower access scope. |
| 0.135.0 | [Verify signed exchange subjects and require expiry by default](../../docs/upgrades/signed-subjects.md). |
| 0.136.0 | [Use S256 for all public clients](../../docs/upgrades/authorization-code.md). The exception requires an authenticated confidential OpenID Connect client and a verified nonce. |
| 0.137.0 | PBKDF2 remains the default. To adopt Argon2id on Node 24.7 or later, preserve `params.settings`. Deploy [mixed readers](guides/add-login.md#password-hashing) everywhere, including the rollback build, before switching writes. |
| 0.137.1 | Mixed readers use a fixed PBKDF2 budget. Set `iterations` to cover the largest stored count. The default is 600,000 and the maximum is 10,000,000. Keep that budget through rollback. |
| 0.138.0 | [Match the issuer and token type your provider sends](../upgrades/client-response-checks.md). Every client refuses a token response whose `token_type` is neither `Bearer` nor `DPoP`. A client with fixed `endpoints` also refuses a callback `iss` that differs from `expectedIssuer`. |
| 0.138.0 | [Keep server error text private](../upgrades/server-error-text.md). Pass a sentence meant for the client as `detail`. |
| 0.138.1 | `pbkdf2Verifier` declines an imported hash whose digest name it does not recognize. A few names made a direct `verify` call throw. `IdentityService` sign-in already declined them. |
| 0.139.0 | [Tell an empty scope from an absent one](../upgrades/empty-scope.md) where your code reads a missing scope as "no permissions". |
| 0.139.0 | [Construct encrypted cookie storage directly](../upgrades/encrypted-cookie-storage.md). |

## Error responses carry only the headers the spec allows

Released in 0.105.0.

An OAuth error response now carries only `Cache-Control`, `Pragma` and
`WWW-Authenticate`, plus `DPoP-Nonce` on `use_dpop_nonce` and `Retry-After`
on `temporarily_unavailable`. `toOAuth2Error` removes every other header from
the error in place, so `createErrorResponse`, `handleError` and every
endpoint of `AuthorizationServer` drop it. An application error can no longer
add `Set-Cookie`, `Location` or a custom header to an error response.

**What to do:** if you set another header on an `OAuth2Error`, set it on the
`Response` after the library builds it instead.

## Endpoints with a fixed answer ignore an application's error code

Released in 0.106.0.

At client authentication, introspection, revocation and the client lookup
before the authorization endpoint validates the redirect URI, the spec fixes
the answer. An `OAuth2Error` below 500 thrown there by a client service,
token store, `canIntrospectToken` or `introspectionClaims` now gives that
fixed answer instead of passing through: `invalid_client`,
`{ "active": false }`, `200`, or `invalid_client` without a redirect. Any
other error, `temporarily_unavailable` included, is `server_error`.

**What to do:** nothing, unless you relied on a client service's or token
store's own error code reaching the client at these endpoints. To refuse a
token at introspection, return `false` from `canIntrospectToken`.

## The authorization endpoint answers POST

Released in 0.106.1.

`ENDPOINT_METHODS.authorization` is now `["GET", "POST"]`, as OpenID Connect
Core section 3.1.2.1 requires, so `routes()` in the Hono and Express adapters
mounts `POST /authorize` too. A form-encoded POST is handled like the
equivalent GET.

**What to do:** nothing, unless you mount routes from `ENDPOINT_METHODS` and
something else already answers `POST /authorize` in your app.

## The token endpoint builds the ID token before it saves the token

Released in 0.107.0.

The token endpoint used to build the ID token after the grant saved the
token, so a `userClaims` hook or signing key that failed left the code spent
or the refresh token rotated with no response. Grants now call the new
`TokenRequest.prepareResponse(token)` after they build the token and before
the store call that commits it, and the server builds the ID token there. A
failure saves nothing: the client can retry with the same code or refresh
token.

**What to do:** nothing for the built-in grants. A custom grant should call
`await request.prepareResponse?.(token)` just before it saves; one that does
not keeps the old order and gets its ID token built after the save. The
`userClaims` hook now runs before the save, so it can run for a request that
is then refused (a code another request redeemed first): keep it free of
side effects. An ID token over `maxIdTokenBytes` now fails the code exchange
before the code is spent, so the client can retry once the budget is raised.

## `scopesSupported` refuses scopes outside it

Released in 0.108.0.

`scopesSupported`, on the server or returned for a request, used to feed
discovery metadata only. It is now also the vocabulary requests are held to:
a requested scope with a token outside it is refused with `invalid_scope` at
the authorization endpoint (redirected back to the client), the device
authorization endpoint and the token endpoint, before `acceptedScope` runs.

**What to do:** list every scope your clients request, `openid` and
`offline_access` included, in `scopesSupported`. If you cannot, leave it
unset: the server then accepts any scope your token policy accepts, but
metadata advertises no `scopes_supported`.

## Passkey ceremonies refuse cross-origin iframes and small RSA keys

Released in 0.110.0.

`PasskeyService` now refuses a registration or sign-in whose
`clientDataJSON` says it ran in a cross-origin iframe (`crossOrigin` true, or
a `topOrigin`), unless the top-level origin is listed in the relying party's
new `topOrigins`. A cross-origin response without `topOrigin`, which some
browsers send, is refused too. It also refuses an RS256 passkey whose
modulus is under 2048 or over 8192 bits, at registration and at sign-in, so a
stored passkey with such a key no longer signs in. A new
`userVerification: "required"` option makes registration and sign-in ask for
user verification and refuse a response without it.

**What to do:** nothing if your sign-in page is never embedded in another
site's page. If you embed it in a page you own on another origin, list that
page's origin in `topOrigins`. Ask anyone with an RS256 passkey under 2048
bits to register a new one.

## `act` in ID tokens and UserInfo comes only from the token's actor

Released in 0.111.0.

The server now sets `act` in ID tokens and UserInfo answers itself: the
token's actor when it has one (an actor `authenticateUser` returned, or one
token exchange recorded), and no `act` otherwise. An `act` member returned by
`userClaims` is dropped.

**What to do:** nothing, unless your `userClaims` returned `act`. Return
`actor` from `authenticateUser` instead.

## Services typed for another client or user fail to compile

Released in 0.112.0.

`ClientService`, `UserService`, `AuthorizationCodeService`,
`DeviceAuthorizationService`, `TokenReader`, `TokenStore` and its slices,
`TokenPolicy`, `TokenGenerator`, `ResourcePolicy`, `Grant` and
`IdentityUserStore` now declare their members as function properties instead
of methods. TypeScript checks the parameters of
function properties strictly, so `new AuthorizationServer({ resolve, grants })`
now refuses, at compile time:

- a `tokenService` typed for another client or user than `clientService`,
  including a `clientService` typed wider than the other services;
- a `clientService` whose `getUser` does not name the user type the other
  services take;
- a `tokenPolicy`, `tokenGenerator` or other grant service typed for another
  user, when a slotted or `extra` grant uses it.

Nothing changes at runtime, and classes that implement these interfaces with
ordinary methods keep compiling.

**What to do:** if the compiler now names one of your services, type it for
the same `{ client; user }` as the others. An object literal or class whose
parameters take a narrower client or user than the server's no longer stands
in for these interfaces.

## Identity seams take plain names

Released in 0.113.0.

The interfaces an application implements to replace a built-in identity
protection drop their `Like` suffix, and the shipped classes that implement
them take a `Default` prefix, as in the Rust crate:

| Before | 1.0 |
| --- | --- |
| `RateLimiterLike` | `RateLimiter` |
| `RateLimiter` (class) | `DefaultRateLimiter` |
| `AccountLockoutLike` | `AccountLockout` |
| `AccountLockout` (class) | `DefaultAccountLockout` |
| `PasswordHasherLike` | `PasswordHasher` |

Nothing changes at runtime.

**What to do:** run the codemod. It renames the class only in files that
use it as a value (`new RateLimiter(...)`) or import the `Like` interface
beside it; a type-only `RateLimiter` reads the same on 1.0, because the class
implements the interface.

## Discovery follows redirects only within the issuer's origin

Released in 0.113.1.

`DirectClient.discover()` used to follow any redirect when `allowPrivateNetwork`
was left on, and refuse every redirect when it was off. It now follows up to
10 redirects that stay on the issuer's origin (same scheme, host and port) in
both modes, and refuses one that goes anywhere else, including from `https:`
to `http:`. With `allowPrivateNetwork: false`, `6to4` addresses
(`2002::/16`), `192.88.99.0/24` and `3fff::/20` are now refused too.

**What to do:** nothing, unless your issuer's well-known path redirects to
another host. Then configure the issuer the redirect points to, or give the
endpoints directly.

## Code guessing is throttled by default, and request flows are held to the floor

Released in 0.113.2.

`MfaService` without a `rateLimiter`, and `IdentityService` with `otp` but no
`rateLimiters.signInCode` or `rateLimiter`, now count attempts in a
`DefaultRateLimiter` over a `MemoryRateLimitStore` (10 per user or email per
15 minutes) instead of not counting at all. A new sign-in code resets that
code's guess cap, so without this nothing bounded guessing.
`requestPasswordReset`, `requestSignInLink` and `requestSignInCode` now take at
least `failedSignInFloorMs` (250 ms by default) whether or not the email has an
account.

**What to do:** behind a load balancer, pass a limiter over a shared store, as
before. Keep delivery hooks quick (enqueue and return), since time above the
floor still shows.

## Public clients cannot introspect

Released in 0.113.3.

The introspection endpoint used to admit a public client that sent only its
`client_id`, and, without `canIntrospectToken`, answer it about any token. It
now refuses a public caller with a 401 `invalid_client`, before the policy
runs. Confidential clients are unchanged: without a policy they may still
introspect any token, which is what a separately registered resource server
needs.

**What to do:** nothing, unless a public client calls the introspection
endpoint. Give that caller a secret, or have it ask your API instead.

## The BFF login hides the provider's error

Released in 0.113.4.

When discovery or the authorization server fails while `HonoBff` starts a
sign-in, the login route now answers `server_error` with the standard text
instead of passing on the provider's own error code, description and link.
The original error stays on the response's `cause` for your logs.

**What to do:** nothing, unless a test expected the provider's error text from
the login route.

## Client checks that tighten what a session accepts

Released in 0.113.4.

- `DirectClient.getUserInfo` throws `ServerError` when an ID token is stored
  and the userinfo response's `sub` is not the ID token's (OpenID Connect Core
  1.0 §5.3.2). `getUser` reads the stored ID token first, so it is unaffected.
- `DirectClient.pollDeviceToken` gives up after 30 minutes without an explicit
  deadline. With the current API, set
  `expiresAtMs: Date.now() + grant.expires_in * 1000` when you receive the
  device authorization response. The wire value is a duration in seconds.
- `isRecentlyAuthenticated` treats an `authenticatedAt` later than `now` as
  recent only while it is within `maxAgeMs` of `now`, so a corrupt far-future
  time no longer passes a step-up check.

**What to do:** nothing for a provider that follows OpenID Connect.

## The development identity provider reads `IDP_SIGNING_KEY`

Released in 0.113.4.

`udibo-oauth2 idp dev` reads its pinned signing key from `IDP_SIGNING_KEY`
instead of `OIDC_SIGNING_KEY`, so a shell that holds a production key never
hands it to the development provider. With a `--config` file, the banner no
longer prints the seeded passwords and client secrets; the built-in demo
config still lists its public ones. The provider decides whether it is on
loopback from the address it actually bound, so a name that resolves beyond
loopback needs `--unsafe-remote-access` too.

**What to do:** rename `OIDC_SIGNING_KEY` to `IDP_SIGNING_KEY` where you start
the development provider, for example in CI.

## Endpoints answer 405 for a method they do not serve

Released in 0.113.5.

`HonoAuthorizationServer.routes()` used to register each endpoint only for its
methods, so another method fell through to the rest of your Hono app, usually
a 404. Each endpoint path now answers `405 Method Not Allowed` with an `Allow`
header that lists its methods (and `HEAD` beside `GET`), as RFC 9110 §15.5.6
asks and as the Rust crate already did.

**What to do:** nothing, unless your app serves another method on one of the
endpoint paths after mounting `routes()`. Register that route before the
authorization server's routes, or on a different path.

## Tokens, codes and secrets are `Secret` values

Released in 0.114.0.

Every token, code and secret the package holds is now a `Secret` (exported from
`@udibo/oauth2/server` and `@udibo/oauth2/client`). `String(secret)`, template
strings, `JSON.stringify` and `console.log` print `[REDACTED]`; read the value
with `secret.expose()` and compare with `secret.equals(other)`, which runs in
constant time. Root `PORTING.md` rule 14 now says the same for every language.

**Stores come first.** A store that writes a model field with `String()`,
a template string or `JSON.stringify` now saves the text `[REDACTED]` for
every token, and every lookup would then match every row. Call `expose()` on
each secret field when you persist it, and wrap the column with
`new Secret(value)` when you read it back. `new Secret("[REDACTED]")` throws,
so a row saved the wrong way fails loudly when it is read. The library also
refuses `[REDACTED]` as a presented token, code or client secret before it
asks your store, and the store contract suites now check that a lookup by
it finds nothing and that every secret field comes back as a `Secret`. Run
your store's contract tests after the upgrade.

What changed type:

- `Token.accessToken`, `RefreshToken.refreshToken`, `AuthorizationCode.code`,
  `DeviceAuthorization.deviceCode` and `.userCode`, and
  `ClientCredentials.clientSecret` are `Secret`. Lookup arguments
  (`getToken(accessToken)`, `getRefreshToken`, `get(code)`,
  `getByDeviceCode`, `getAuthenticated(id, secret)`) stay `string`.
- Generators (`generateAccessToken`, `generateRefreshToken`, `generateCode`,
  `generateDeviceCode`, `generateUserCode`) may return a `string` or a
  `Secret`; their declared return type is `Promise<SecretInput>`.
- Client: `TokenBundle.accessToken` and `.idToken`, the value
  `RefreshTokenStorage` holds, `AuthRequestRecord.codeVerifier` and
  `.replacesSession`, and the results of `refresh()` and `getAccessToken()`
  are `Secret`. `clientSecret` options accept a `string` or a `Secret`.
- BFF: `SessionData.refreshToken` and the session's tokens are `Secret`.
  `createTestSession` still accepts plain text.
- Identity: `DeliveryMessage.token`, `CodeDeliveryMessage.code`, the code
  `onDeliver` receives, `CreatedToken.token`, `SignInLinkBinding.nonce`,
  `MfaTotpRecord.secretBase32` and `.pendingSecretBase32`,
  `MfaEnrollmentStart.base32` and `.otpauthUri`, recovery codes,
  `GeneratedTotpSecret.base32`, `ExternalAuthTransient.codeVerifier` and
  `OAuth2TokenResult.accessToken` are `Secret`. Provider `clientSecret` and
  Apple's `privateKey` accept either form. `DeliveryMessage.url` stays a
  string, since it is the link you send.
- Wire types (`TokenResponse`, `DeviceAuthorizationResponse`) stay `string`.

To write a record to JSON, use the pairs that expose and rewrap its secrets:
`storedTokenBundle` / `restoreTokenBundle` and `storedAuthRequestRecord` /
`restoreAuthRequestRecord` (`@udibo/oauth2/client`), `storedSessionData` /
`restoreSessionData` (`@udibo/oauth2/hono/bff`) and
`storedExternalAuthTransient` / `restoreExternalAuthTransient`
(`@udibo/oauth2/identity/external`). The built-in stores already do.

**What to do:** the type checker finds most sites, but not these, so search
for them:

- Template strings and `String()` around a token or code, such as
  `` `Bearer ${token.accessToken}` `` or a cache key built from one.
- `===` or `!==` between two secrets, which compares objects; use
  `equals`.
- A secret used as a `Map` key or in a `Set`.
- Truthiness checks such as `if (!token.accessToken)`: a `Secret` is always
  truthy, so check `isEmpty`.
- `typeof value === "string"` checks on a field that is now a `Secret`.
- Values passed to a parameter typed `unknown` or `any`, such as SQL
  parameters, `JSON.stringify`, `structuredClone`, `postMessage` and
  IndexedDB `put`. A structured clone of a `Secret` carries no value.
- Tests that compare a secret with a string; compare `secret.expose()`.

The codemod cannot make this change: whether a site needs the value or the
redacted form depends on where the value goes.

## The development identity provider redirects after logout only for a named client

Released in 0.114.1.

`udibo-oauth2 idp dev` used to send a logout request with no `client_id` and
no verifying `id_token_hint` to its `post_logout_redirect_uri` when any
configured client had registered that URI. It now answers the 400 "Invalid
logout request" page instead, as OpenID Connect RP-Initiated Logout expects
and as the OpenID Foundation logout tests check. `handleEndSessionRequest`
itself is unchanged.

**What to do:** send `id_token_hint` (or `client_id`) with the logout request.
If your tests restart the provider between sign-in and logout, pin its
signing key with `signingKey` or `IDP_SIGNING_KEY` so the old ID token still
verifies.

## Signed tokens must use canonical base64url

Released in 0.114.2.

Every segment of a signed token the library verifies (JWT access tokens, ID
tokens, DPoP proofs and Apple ID tokens) must now be the one unpadded base64url
spelling of its bytes, as RFC 7515 section 2 defines. A segment with `=`
padding, non-zero bits after its last whole byte, or a character outside the
base64url alphabet is refused as an invalid token, even when its decoded bytes
would verify. Before, several strings could verify as the same token, so a
denylist, cache or replay check keyed on the token string could be bypassed
by re-spelling it. Go and Rust refuse the same spellings
(`conformance/vectors/jws.json`).

**What to do:** nothing, unless something re-encodes tokens after they are
issued. Standard JOSE libraries already produce canonical tokens.

## The BFF proxy refuses dot segments

Released in 0.114.3.

`resolveProxyUrl`, and so the BFF proxy, now refuses a request whose path has
a `.` or `..` segment, percent-encoded (`%2e%2e`) or split by a backslash too,
instead of resolving it. A router that matches the raw path, as Go's and
Rust's do, would otherwise send `/api/../admin` to the upstream as `/admin`
when the mount prefix is kept, carrying the session's access token outside the
mount. Hono matches the resolved path, so this package was not exposed, but
the rule is now the same in all three languages
(`conformance/vectors/bff-proxy-url.json`).

**What to do:** nothing for browser traffic, since browsers resolve dot
segments before they send a request. A client that sends them on purpose now
gets `400 invalid_request`.

## Mail flows are throttled by default

Released in 0.114.4.

`IdentityService` now bounds every flow that sends mail to an address the
caller names (`requestPasswordReset`, `requestEmailVerification`,
`requestAccountUnlock`, sign-in links and sign-in codes) even when you pass no
limiter: with neither `rateLimiter` nor the flow's entry in `rateLimiters`
set, they count 10 requests per address or user per 15 minutes in one
process-local `DefaultRateLimiter`. Before, only sign-in codes had this
default, so a script could make the server send unlimited reset or link mail
to one inbox. `signIn` is unchanged: it stays unthrottled without a limiter,
because a per-identifier limit lets anyone hold a known account out. Go and
Rust apply the same defaults.

**What to do:** nothing if you already pass `rateLimiter` or per-flow
limiters. Behind a load balancer, pass a limiter over a shared store so every
instance counts together. A test that sends more than ten requests for one
address now needs its own limiter.

## The BFF proxy refuses control characters and more hidden dot segments

Released in 0.114.5.

`resolveProxyUrl`, which the `HonoBff` proxy uses, now refuses a request URL
that holds a C0 control character or DEL ("proxy path has a control
character") or whose scheme is not followed by `//` ("invalid inbound URL").
Before, the URL parser stripped tabs and newlines after the dot-segment check,
so `/api/.<TAB>./admin` resolved to `/admin`. It also refuses a segment that
an upstream could still read as `..`: `..` before a `;` path parameter
(`..;x`) and a double-encoded `%252e%252e`. Go and Rust refuse the same inputs
(`conformance/vectors/bff-proxy-url.json`).

**What to do:** nothing for browser traffic. A client that sends such paths on
purpose now gets `400 invalid_request`.

## A pinned `max_age=0` refuses an old `auth_time`

Released in 0.114.5.

With `max_age=0` pinned in `extraParams`, `/auth/callback` used to accept any
past `auth_time`, so an issuer that ignored `max_age` and reused an old session
passed the check. It now accepts an `auth_time` at most ten minutes, the
pending sign-in's lifetime, plus the 60-second allowance old, and refuses an
older one with `login_required`. Go and Rust match.

**What to do:** nothing if your issuer honors `max_age`. If it does not, users
now see `login_required` instead of a silent pass.

## External sign-in verifies ID token signatures

Released in 0.117.0.

`oidcProvider` and `googleProvider` used to accept the ID token from the
provider's token endpoint without checking its signature, relying on the HTTPS
exchange alone. They now verify it against the provider's JWKS, the discovered
`jwks_uri`, as `appleProvider` already did. Only ES256 and RS256 are accepted,
an unsecured (`alg: "none"`) token is refused, and a JWKS that cannot be
fetched refuses the sign-in with `provider_error`. A token signed by an
unknown key refetches the JWKS at most once every 30 seconds.

The same release tightens the other ID token and callback checks in every
connector:

- `exp`, `nbf` and `iat` share one clock tolerance of 120 seconds, set with
  the new `clockToleranceSeconds` option. An `nbf` or `iat` further ahead than
  that is refused. `at_hash`, when present, must match the access token.
- A UserInfo response for another `sub` refuses the sign-in instead of being
  ignored.
- `email` and `email_verified` come from one source as a pair. When UserInfo
  gives an address, it wins, and it is verified only if UserInfo itself says
  `email_verified: true`. Before, a UserInfo address kept the ID token's flag.
- A callback that repeats `state`, `code`, `iss`, `error` or
  `error_description` is refused with `invalid_callback`.
- A pending sign-in is expired once its age reaches `maxTransientAgeMs`, not
  only once it passes it.

Go and Rust match.

**What to do:** nothing for a provider that publishes `jwks_uri` in its
discovery document, as every OpenID Connect provider must. A provider whose
discovery has no `jwks_uri` now fails with `configuration`. If you link
accounts by email, a UserInfo address is now treated as unverified unless
UserInfo says otherwise, so some sign-ins that used to auto-link fall back to
your unverified-email path.

## External sign-in: stricter ID token and JWKS handling

Released in 0.117.1.

The connectors' ID token and key checks now match in TypeScript, Rust and
Go:

- An ID token without `iat` is refused, as OpenID Connect requires. So is a
  token whose `typ` header is present and is not `JWT` (for example
  `at+jwt` or `logout+jwt`).
- A published RSA key shorter than 2048 bits verifies nothing, and a JWKS
  with more than 128 keys is refused. A JWKS may now be up to 256 KiB, the
  same limit clients use, instead of 64 KiB.
- Concurrent sign-ins share one JWKS fetch. After a failed fetch, sign-ins
  are refused without asking the provider again for 30 seconds. The JWKS
  request no longer follows redirects (the OpenID Connect connector already
  refused them; Apple's key request followed them).
- A pending sign-in whose `createdAt` is in the future is refused with
  `transient_expired`.
- When UserInfo repeats the ID token's address byte for byte and gives no
  `email_verified` of its own, the ID token's flag now stands, because the
  signed token vouches for that address. A UserInfo address that differs in
  any way still counts as verified only if UserInfo says so, and an empty
  UserInfo address counts as absent.
- UserInfo can no longer replace `c_hash`, `s_hash`, `jti`, `cnf` or
  `sub_jwk` in the profile's `raw` claims, joining the protocol claims it
  already could not override, and UserInfo members named `__proto__`,
  `constructor` or `prototype` are dropped.
- An `ExternalAuthError` message is for your logs. It may quote values the
  provider chose, flattened and cut at 200 characters, so do not show it to
  end users; show your own text for its `code`.

Go's default ID token key cache lifetime (`DefaultIDTokenKeyTTL`) is now one
hour, as in TypeScript and Rust. A token that names an unknown key still
refetches the set, at most every 30 seconds, so after a provider rotates its
keys, Apple sign-ins can be refused for up to 30 seconds.

**What to do:** nothing for a standard provider. If you link accounts by
email, providers whose UserInfo repeats the address without the flag
auto-link again, as they did before 0.117.0.

## Clients and BFFs verify ID token signatures

Released in 0.118.0.

`DirectClient` and `HonoBff` used to accept an `id_token` from the token
endpoint after checking only `iss`, `aud` and `exp`, without checking its
signature. Every `id_token` the client receives, from a code exchange, a
refresh, the device flow or a token exchange, is now verified before the
response is returned or stored:

- The signature must verify against the issuer's keys: the discovered
  `jwks_uri` with `issuer`, `endpoints.jwks` with explicit endpoints, or a
  key set you pass as `idTokenKeys`. `ES256` and `RS256` are accepted by
  default (`idTokenAlgorithms` narrows them). With `issuer`, only the ones the
  discovery document lists in `id_token_signing_alg_values_supported` are
  accepted. Unsigned tokens and symmetric algorithms are refused.
- The claims follow the same rules as the external sign-in connectors:
  `iss`, `aud`, `azp` when `aud` has several values, `exp`, a required `iat`,
  and `nbf`, with 120 seconds of clock tolerance. A refreshed `id_token` must
  keep the session's `iss` and `sub`.
- The JWKS is cached for an hour. A token naming an unknown key refetches it
  at most every 30 seconds, and concurrent requests share one fetch. A JWKS
  that cannot be fetched refuses the response.
- Any failure throws a `ServerError` with one fixed message. Nothing from the
  token is in the message; the reason is in its `cause`.
- `verifyIdToken(idToken)` is new. Call it on an `id_token` you got any other
  way. `decodeIdToken` still checks nothing, and its documentation now says so
  first.

**What to do:** a client built with `issuer` needs no change, as long as the
server publishes `jwks_uri`. A client built with `endpoints` that include
`authorization` or `deviceAuthorization` must now also set `endpoints.jwks`
(or `idTokenKeys`) and `expectedIssuer`, the issuer an `id_token`'s `iss` must
equal. Otherwise the constructor throws. `HonoBff` throws for a client that
cannot verify ID tokens. A client with only a token endpoint may leave both
out, but then refuses any response that carries an `id_token`. For example, a
BFF that used explicit endpoints with no issuer check:

```ts
import { DirectClient } from "@udibo/oauth2/client";

const client = new DirectClient({
  clientId: "dashboard",
  clientSecret: process.env.CLIENT_SECRET!,
  endpoints: {
    authorization: "https://auth.example.com/oauth2/authorize",
    token: "https://auth.example.com/oauth2/token",
    jwks: "https://auth.example.com/oauth2/jwks",
  },
  expectedIssuer: "https://auth.example.com",
});
```

## The generic OAuth 2.0 connector checks its configuration and callbacks more strictly

Released in 0.120.0.

`oauth2Provider` (and so `discordProvider` and `githubProvider`) now behaves
the same as the Rust and Go connectors:

- `authorizationEndpoint`, `tokenEndpoint`, `userInfoEndpoint` and `issuer`
  must be `https` URLs without user information or a fragment. Plain `http`
  is allowed only when the host is written exactly `localhost`, `127.0.0.1`
  or `[::1]`, for development. Anything else throws an `ExternalAuthError`
  with code `configuration` from `oauth2Provider`.
- `authorizationParams`, and the authorization endpoint's own query, may not
  name `client_secret`, `code_verifier`, `access_token`, `code_challenge`,
  `code_challenge_method` or `nonce`. Names are compared exactly, case
  included. Such a configuration throws a `configuration` error. Other
  parameters are sent as before, and the connector's own `response_type`,
  `client_id`, `redirect_uri`, `scope`, `state` and `prompt` still win.
- A callback that carries `iss` is refused with `invalid_callback` when no
  `issuer` is configured, before the code is redeemed. Before, the `iss` was
  ignored.
- Without a `userInfoEndpoint`, the profile's `raw` is now `{}`. It used to
  be the token response, access token included. `mapProfile` still receives
  the token response as `profile` and in `tokens.raw`.
- The profile request (and GitHub's email request) no longer follows
  redirects. A redirect is a `provider_error`.

**What to do:** if a provider sends `iss` in its authorization responses, set
`issuer` to its issuer identifier (and `authorizationResponseIssParameterSupported: true`
if it always sends it); otherwise every sign-in fails with `invalid_callback`.
Move any credential out of `authorizationParams`. If you read `raw` for a
provider without a profile endpoint, read the token response in `mapProfile`
instead.

## GitHub and Discord sign-in check the profile more strictly

Released in 0.120.0.

- `githubProvider` refuses a callback whose `iss` is not
  `https://github.com` with `invalid_callback`, before the code is redeemed.
  GitHub does not send `iss` today, so normal sign-ins are unaffected.
- `githubProvider` refuses a profile whose `id` is not a positive integer
  with `provider_error`, and reads `/user/emails` only after `/user`
  succeeds.
- `discordProvider` sets `picture` only when the avatar is a lowercase hex
  image hash (optionally `a_`-prefixed); any other value gives no picture.

**What to do:** nothing, unless you relied on one of these values passing
through.

## External sign-in refuses an unsafe callback URI

Released in 0.120.0.

`ExternalAuthFlow.start` refuses a `redirectUri` that is not an absolute
https URL with `configuration`, before it builds the authorization URL. Plain
http is allowed only on a host written exactly `localhost`, `127.0.0.1` or
`[::1]`, or (since 0.126.0) on a `*.localhost` host such as
`http://tenant.app.localhost:3000`, for development. A callback URI with user information, a fragment or
a backslash is refused too. The Rust and Go ports apply the same rule.

**What to do:** register an https callback URI with each provider, or a
loopback one while developing.

## Passkey origins must be on the RP ID

Released in 0.121.0.

`PasskeyService` throws a `TypeError` from every start and finish call when
an entry of `relyingParty.origins` is not a serialised https origin whose host
is the RP ID or a subdomain of it, such as `https://login.example.com` for the
RP ID `example.com`. Plain http is allowed only on `localhost` (and, since
0.126.0, on a `*.localhost` host). A path, a trailing slash, a default
port or upper-case letters are refused too. A browser accepts a passkey from
an origin outside the RP ID only as a related origin, which goes in the
`relatedOrigins` option added in 0.126.0. The Rust port refuses it in
`PasskeyRelyingParty::new` with `PasskeyConfigError::Origin`, and the Go port
already refused it in `passkey.New`.

**What to do:** list each origin exactly as the browser reports it, for
example `https://login.example.com`, under an RP ID it belongs to. Move an
origin on another domain, such as a customer's own domain, to
`relatedOrigins`, and list it in `https://{rpId}/.well-known/webauthn`.

## An `expires_in` of 0 means the token has expired

Released in 0.121.4.

`DirectClient` used to treat a token response with `expires_in: 0` as having
no known expiry, so the access token was used until a resource refused it. It
now sets the access expiry (`accessTokenExpiresAtMs` since 0.135.0) to the
time of the response, as RFC 6749
section 5.1 defines `expires_in` as the token's lifetime in seconds, so
`getAccessToken` refreshes before it hands the token out. A response without
`expires_in` still leaves the expiry unknown. The Rust, Go, Python and Java
clients follow the same rule.

**What to do:** nothing, unless your authorization server sends
`expires_in: 0` for tokens that do not expire. Have it omit `expires_in`
instead.

## A loopback redirect URI matches only as written

Released in 0.124.0.

`matchRedirectUri` lets a request to a registered loopback IP literal such as
`http://127.0.0.1/callback` use any port, as RFC 8252 section 7.3 asks. It used
to compare the two URIs after WHATWG URL parsing, so `http://@127.1.:0/callback`,
`http://127.1:53211/callback`, `http://2130706433:53211/callback` and
`http://[0:0::1]:53211/callback` all matched. It now compares the text: the
scheme, the host and everything after the authority must be written exactly as
registered, and only the port may differ, as a decimal port from 1 to 65535
without leading zeros. User information, another spelling of the address, a
trailing dot or an upper-case scheme never matches. The Rust, Go and Python
matchers follow the same rule, pinned by `conformance/vectors/redirect-uri.json`.

**What to do:** nothing for native apps, which send the address as
`127.0.0.1` or `[::1]`. If a client registered a loopback redirect in another
spelling, register it as `http://127.0.0.1/...` or `http://[::1]/...`.
