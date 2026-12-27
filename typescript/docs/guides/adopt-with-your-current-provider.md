# Adopt the package with your current provider

You can move an application to `@udibo/oauth2` without changing where its users
sign in. Replace the provider's SDK, or the OAuth library your own server is
built on, and leave the issuer, the users and the client registrations as they
are. Changing the authorization server then becomes a second, separate change.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](https://github.com/udibo/oauth2/blob/main/docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

| Phase | Change | Verify before continuing |
| ----- | ------ | ------------------------ |
| A | Replace the OAuth library. | Users can still sign in with the current issuer. The API accepts the expected access tokens. |
| B | Register the app with the new issuer. | Callbacks, scopes, token validation and account mapping work with the new registration. |

This guide covers phase A. Phase B is in
[Move to another authorization server](migrate-passwords.md#move-to-another-authorization-server).

If sign-in fails in phase A, compare the callback, requested scopes and
session handling with the previous deployment. When you run the
authorization server yourself, check the server’s protocol behavior too.
See
[An authorization server built on another library](#an-authorization-server-built-on-another-library).
Run the sign-in and API checks again with the new issuer in phase B.
Different token formats or claims may require application changes.

- **[Before you change code](#before-you-change-code)**
- **[An app that signs in through a hosted provider](#an-app-that-signs-in-through-a-hosted-provider)**
- **[An authorization server built on another library](#an-authorization-server-built-on-another-library)**
- **[An API that checks access tokens](#an-api-that-checks-access-tokens)**
- **[Verify phase A](#verify-phase-a)**

## Before you change code

Write down what the current integration does, from its configuration and from
a signed-in session, not from memory:

| Area           | What to record                                                                                          |
| -------------- | ------------------------------------------------------------------------------------------------------- |
| Issuer         | The `issuer` value in the provider's discovery document, character for character                        |
| Client         | Its ID, whether it has a secret, its registered callback and logout URLs                                |
| Request        | Scopes, and any parameter the provider needs beyond the standard ones, such as an API `audience`        |
| Tokens         | Where they are held, whether a refresh token is issued, and what a page reload does to a signed-in user |
| API            | What it verifies on an access token: signature, issuer, audience, scopes                                |
| Existing users | Which sessions and refresh tokens are outstanding, and how long they last                               |

Add tests for that behavior before the change, and keep them passing through
it. Change a test only where the protocol changes on purpose.

Record the issuer exactly as the provider publishes it. `DirectClient`
discovers its endpoints from `issuer` and refuses a discovery document that
names a different one, ignoring only a trailing slash. `JwksTokenReader`
compares a token's `iss` claim with its `issuer` option exactly, so a trailing
slash the provider includes matters to an API.

## An app that signs in through a hosted provider

Replace the provider's SDK with `DirectClient` from `@udibo/oauth2/client`,
configured with the same issuer and the same client registration. A browser
app with a backend should hold its tokens on the server instead; that is a
larger change, described in [Use Udibo's identity service](use-udibo.md#how-sign-in-flows),
and it can follow phase A.

The public example
[`udibo/migrate-from-auth0-react`](https://github.com/udibo/migrate-from-auth0-react)
does this to Auth0's React single-page sample. Its
[step 0 to step 1 comparison](https://github.com/udibo/migrate-from-auth0-react/compare/step-0-upstream...step-1-udibo-package)
is the whole of phase A for that app, and its tests sign in before and after.
What each part of the provider's React SDK became:

| Provider SDK                                  | `@udibo/oauth2`                                                                 |
| --------------------------------------------- | ------------------------------------------------------------------------------- |
| The provider component with domain and client | `OAuth2Provider` with a `DirectClient` built from the issuer and client ID      |
| Completing sign-in on the page it returns to  | `OAuth2Callback` rendered when the URL carries `state` with `code` or `error`   |
| The session hook                              | `useOAuth2()` for `user`, `isLoading`, `error`, `login` and `logout`            |
| A higher-order component guarding a page      | `RequireAuth` around the page                                                   |
| Getting an access token silently              | `useDirectClient().getAccessToken()`, or `client.fetch`                         |
| Logging out with a return address             | `logout({ returnTo })`                                                          |
| Provider-specific settings                    | An issuer URL, a client ID and, where the provider needs one, an audience value |

```tsx
import { DirectClient } from "@udibo/oauth2/client";
import { OAuth2Callback, OAuth2Provider, RequireAuth, useOAuth2 } from "@udibo/oauth2/react";

declare const settings: { issuer: string; clientId: string; audience?: string };

const client = new DirectClient({
  issuer: settings.issuer,
  clientId: settings.clientId,
  redirectUri: window.location.origin,
  scope: "openid profile email",
  ...(settings.audience ? { authorizationParams: { audience: settings.audience } } : {}),
});

function isAuthorizationResponse(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.has("state") && (params.has("code") || params.has("error"));
}

function Account() {
  const { user, logout } = useOAuth2();
  return (
    <section>
      <p>Signed in as {String(user?.name ?? user?.sub ?? "user")}</p>
      <button onClick={() => logout({ returnTo: window.location.origin })}>Sign out</button>
    </section>
  );
}

export function App() {
  return (
    <OAuth2Provider client={client}>
      {isAuthorizationResponse(window.location.search) ? (
        <OAuth2Callback pending={<p>Signing in…</p>} />
      ) : (
        <RequireAuth fallback={<p>Checking your session…</p>}>
          <Account />
        </RequireAuth>
      )}
    </OAuth2Provider>
  );
}
```

Set `authorizationParams` on `DirectClient` for parameters the provider
needs on every sign-in. The example's
[`src/auth.js`](https://github.com/udibo/migrate-from-auth0-react/blob/step-1-udibo-package/src/auth.js)
sets `audience` so Auth0 issues a JWT access token for the API even when
`RequireAuth` starts the redirect. A call to `client.login()` can override a
default by passing the same key in `extraParams`.

Omitting `clientSecret` makes this a public client, which is what a browser
needs. With an app router, pass `OAuth2Callback` an `onNavigate` that calls the
router; [React integration](react.md) covers the components.

### Behavior to check against the old SDK

Provider SDKs differ in what they do beyond the protocol. These are the
differences the example met; compare each with your inventory:

- **A reload starts signed out unless a refresh token is stored.** In a
  browser, `DirectClient` keeps tokens in memory by default and does not ask
  the provider again in a hidden frame. A protected page then starts a
  sign-in, which the provider completes without a password while its own
  session lasts. To stay signed in across reloads, have the provider issue a
  refresh token and pass `IndexedDBRefreshTokenStorage` as
  `refreshTokenStorage`.
- **There is no pop-up flow.** Sign-in and consent happen by redirect.
  `login({ returnTo })` brings the user back to the page they left.
- **An expired access token with no refresh token needs a new sign-in.**
  `getAccessToken()` throws `InvalidGrantError` in that case.
- **The ID token is verified.** The client checks the signature of every
  `id_token` it receives against the provider's JWKS, then its issuer,
  audience and expiry. With `issuer` the JWKS comes from discovery; with
  explicit `endpoints`, set `endpoints.jwks` and `expectedIssuer`. Check a
  token that reached you any other way with `client.verifyIdToken`.

## Choose between two OpenID Connect providers

For two providers, register one callback path per issuer and look up
the configuration by a fixed name. Route a callback only to the client
that started its sign-in. Use the issuer and subject together as the
[account identifier](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability).

With Node.js 22.18 or later, run `npm install @udibo/oauth2`,
save the program as `providers.mts` and run `node providers.mts`.
Both in-memory issuers use the same subject value.

```ts
import assert from "node:assert/strict";
import {
  DirectClient,
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
} from "@udibo/oauth2/client";
import { createFakeTenant } from "@udibo/oauth2/testing";

const app = "https://app.example";
const providers = new Map([
  ["work", "https://work.example"],
  ["community", "https://community.example"],
]);

function registration(name: string) {
  const issuer = providers.get(name);
  if (!issuer) throw new Error("Unknown provider");
  return { issuer, redirectUri: app + "/callback/" + name, clientId: name };
}

async function login(name: string) {
  const config = registration(name);
  const tenant = await createFakeTenant({ issuer: config.issuer });
  await tenant.addClient({ id: config.clientId, redirectUris: [config.redirectUri] });
  await tenant.addUser({ id: "42", username: "ada" });
  tenant.signInAs("42");

  const client = new DirectClient({
    ...config,
    authRequestStorage: new MemoryAuthRequestStorage(),
    refreshTokenStorage: new MemoryRefreshTokenStorage(),
    fetch: (input, init) => tenant.fetch(new Request(input, init)),
  });
  const start = await client.login({ scope: "openid" });
  const target = new URL(start.url);
  assert.equal(target.origin, config.issuer);
  assert.equal(target.searchParams.get("redirect_uri"), config.redirectUri);
  const response = await tenant.fetch(new Request(target));
  const location = response.headers.get("location");
  assert.ok(location);
  const callback = new URL(location);
  assert.equal(callback.origin + callback.pathname, config.redirectUri);

  const result = await client.handleAuthorizationCallback(callback.searchParams);
  assert.ok(result.tokens.idToken);
  const user = await client.getUser();
  assert.ok(user?.sub);
  return [config.issuer, user.sub] as const;
}

assert.throws(() => registration("other"), /Unknown provider/);
const work = await login("work");
const community = await login("community");
assert.equal(work[1], community[1]);
assert.notDeepEqual(work, community);
console.log("Same subject, two accounts");
```

Expect `Same subject, two accounts`. The two clients send different
callback URLs. They verify their ID tokens against different issuers.
Using the subject by itself would join unrelated accounts.

For a React app with a Spring backend, the frontend can send a fixed
provider name to the backend. Have one side own the callback and keep
the pending request bound to that browser. Keep the issuer configuration
on that side. Reject unknown names before discovery. Never accept an issuer
URL from the callback to choose a client.

The test uses fresh stores for two separate sign-ins. When callbacks can
reach a different server process, use shared storage for pending requests.
[Choose the React callback route](react.md#choose-the-callback-route-in-react)
before changing the registered URLs.

## An authorization server built on another library

When your app is its own authorization server, built on a library such as
`oauth2-server` or `@node-oauth/oauth2-server`, the current provider is your
own server. Phase A replaces the library and keeps your users, clients, login
page and database.

On Express, the package's adapters take the place of the library's middleware:

- **Endpoints.** Mount `ExpressAuthorizationServer`'s `routes()` before your
  body parsers.
  [Mount the endpoints on Express](host-an-authorization-server.md#mount-the-endpoints-on-express)
  has the wiring and the reason for the order.
- **Protected routes.** Put them behind `ExpressResourceServer`'s `protect()`,
  as in [Protect an API, on Express](protect-an-api.md#on-express).
- **Storage.** The library's single model object becomes separate services
  over the same tables.

How a model written for those libraries maps onto the package's services:

| Model method                                    | `@udibo/oauth2`                                                                                    |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `getAccessToken`                                | `getToken` on the token service, which is all a resource server needs                              |
| `getRefreshToken`                               | `getRefreshToken` on the token service                                                             |
| `getClient(id, secret)`                         | `ClientService.get(id)` and `getAuthenticated(id, secret)`                                |
| `saveToken`                                     | `save` and `saveRefreshToken`, `exchangeCode` for the code grant, and `rotate` for a refresh       |
| `revokeToken`                                   | `revoke` for the revocation endpoint; `rotate` claims the old token on a refresh                   |
| `saveAuthorizationCode`, `getAuthorizationCode` | `save` and `get` on the authorization code service                                                 |
| `revokeAuthorizationCode`                       | `revoke` on the authorization code service; `exchangeCode` on the token service claims it          |
| No equivalent                                   | `revokeCode` on the token service, which revokes the tokens issued from a code presented twice     |
| `validateScope`                                 | `acceptedScope(client, user, scope)` on the token policy                                           |
| `verifyScope`                                   | `protect(scope)` or `requireScope(scope)` in middleware                                            |

The token service must implement `rotate` for the refresh grant and
`exchangeCode` for the code grant. Each makes a refresh or a code exchange one
atomic step: the claim of the old refresh token or the code and the save of
the new token succeed or fail together.

[Host authorization for your app](host-an-authorization-server.md) describes each
service. Run your implementations through the package's contract suites before
you rely on them; [Integration testing](testing.md) shows how. They exercise
the cases a hand-written store most often gets wrong, such as two requests
redeeming one authorization code.

Plan the cutover as its own step, since clients that work today may need to
change first:

- **PKCE, `state` and grants.** The authorization code grant requires an S256
  `code_challenge` from every client, confidential ones included, unless you
  opt in to the confidential OpenID Connect exception with
  `requirePKCE: false`. The client must request and receive `openid`, send a
  fresh nonce, authenticate at redemption and check that nonce in the verified
  ID token before using the tokens. With PKCE required, the authorization
  endpoint refuses to issue a code without a challenge, and the token endpoint
  requires the matching `code_verifier` to redeem the code. The authorization
  endpoint refuses any request without `state` and accepts only `response_type=code`, so an
  implicit-flow client is refused. The password grant exists only as the
  deprecated `PasswordGrant`. Find the clients that rely on any of these, and
  move them, before the switch.
- **Stored secrets and tokens.** If the new services store digests where the
  old model stored plain values, migrate the rows in one transaction, and
  treat backups from before the cutover as live credentials until the tokens
  in them expire.
- **Outstanding tokens and sessions.** Decide which access tokens, refresh
  tokens and authorization codes survive, and tell client owners what their
  users will see.
- **Rollback.** Keep the previous deployment and a backup until the new one
  has run through a full refresh-token lifetime.

## An API that checks access tokens

An API does not have to move in phase A. If it verifies the provider's tokens
with other middleware today, it can keep doing so while the client changes.
The example's API stayed as it was at step 1 and changed only how it reads its
issuer and audience settings.

To move it, use a resource server with a token reader, as
[Protect an API](protect-an-api.md) describes. `JwksTokenReader` checks JWT
access tokens against the issuer's published keys. By default it accepts
tokens in the RFC 9068 profile: a `typ` header of `at+jwt`, and `client_id`,
`jti` and `sub` claims. For an issuer that deviates, `types`, `clientIdClaim`
and `tokenIdClaim` name what it sends instead. The reader checks only that
those claims are present, so point `clientIdClaim` at a claim the issuer's ID
tokens do not carry, and `tokenIdClaim` at one that is unique to each token.
If you widen `types`, give the API an `audience` that is not a client ID,
since an ID token's `aud` is one. A token that carries no unique
identifier claim cannot be accepted, so check a real token from your provider
before choosing this reader. For opaque tokens, use
`IntrospectionTokenReader`, or your own `getToken` over the token table.

## Verify phase A

Phase A is done when, against the current provider and with nothing changed
there:

1. A signed-out visitor reaches the provider's login page from a protected
   page, and returns signed in to the page they asked for.
2. The sign-in request carries what the old one did: the same client ID,
   callback, scopes and provider-specific parameters, plus PKCE and `state`.
3. A user who was signed in before the deployment can still use the app, or
   signs in again in the way you planned and announced.
4. The API accepts a token the new client obtained, and still refuses a
   missing, altered or wrong-audience token.
5. Logging out ends the app's session and, where the provider advertises an
   `end_session_endpoint`, the provider's.
6. The previous deployment can be restored without touching the provider.

Run the same checks in CI without the provider's credentials by pointing the
app at the [local identity provider](run-a-local-identity-provider.md), and
against a test tenant of the provider on a schedule. In the Auth0 React
example, step 0 needs Auth0 for its browser tests. From
[`step-1-udibo-package`](https://github.com/udibo/migrate-from-auth0-react/blob/step-1-udibo-package/playwright.config.mjs)
onward, Playwright starts the local provider from `e2e/idp.json`. It adds
the app's exact origin, including the port, to `corsOrigins` and the client's
`postLogoutRedirectUris`. The provider answers
[browser requests](run-a-local-identity-provider.md#browser-apps-and-cors)
directly, including requests for signing keys.

Then plan phase B as a separate change:
[Move to another authorization server](migrate-passwords.md#move-to-another-authorization-server).
