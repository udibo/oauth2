# Use Udibo's identity service

Udibo handles sign-in and issues tokens for your application. Your backend
completes the OAuth2 callback, maintains an application session, and protects
application data.

You need a Udibo account to register your application;
[create one](https://www.udibo.com/create-account) if you have none. To develop without an
account, use the [local identity provider](run-a-local-identity-provider.md) or
the
[external-auth example](../../examples/hono/app-with-external-auth/README.md).

## What you need

Register a confidential application in your tenant's dashboard, as described in
[Connect your first application](https://www.udibo.com/docs/identity/get-started).
Gather these values for your backend.

| Value                               | Use                                                                          |
| ----------------------------------- | ---------------------------------------------------------------------------- |
| Issuer URL                          | Your tenant's issuer, `https://{tenant-id}.udibo.com`; not your app's origin |
| Client ID and secret                | A confidential client registration for your backend                          |
| Callback URL                        | An exact registered URL, such as `https://app.example.com/auth/callback`     |
| Introspection or JWKS configuration | Token validation for your API; use the mode configured for the application   |

For sign-in with session renewal, check **Authorization code** and
**Refresh token** under **More settings** → **Grants**. A new server app
starts with both selected. For a saved application, choose **Edit** →
**How it signs in** → **Grants**.

After saving, copy the client ID. Open **Credentials** and choose
**Create new secret**. Store the secret on the server when it appears.
You can only see it once.

Request `openid` in your sign-in request. Add `profile` or `email` if your app
needs those claims. The **Allowed scopes** field on the registration form
is for machine clients. Requesting `offline_access` alone won't enable
the **Refresh token** grant.

Use separate registrations and secrets for development and production. Keep
client credentials on the backend. The issuer and client ID are identifiers; a
client secret is a credential.

## Put the BFF on your app's origin

Mount the BFF at `/auth`. The browser talks to your own backend using its
session cookie. It never needs your client secret or refresh token.

### How sign-in flows

The same flow applies when the issuer is your own authorization server.

```mermaid
sequenceDiagram
    participant Browser
    participant App as Your app / BFF
    participant Issuer as Udibo or your app's authorization server
    participant API as Your API
    Browser->>App: Start sign-in
    App-->>Browser: Redirect to authorization endpoint
    Browser->>Issuer: Sign in
    Issuer-->>Browser: Redirect back with code and state
    Browser->>App: Complete callback
    App->>Issuer: Exchange code with PKCE and client authentication
    Issuer-->>App: Tokens
    App-->>Browser: Session cookie
    Browser->>App: Request application data
    App->>API: Access token
    API-->>Browser: Application data, through the BFF
```

For an Express app signing users in through an OpenID provider, see
[Add sign-in to Express](add-sign-in.md).

### Mount the BFF

The following is integration wiring. `sessions` is a persistent `SessionStore`
you implement for your app; `resourceServer` validates access tokens using the
[API protection guide](protect-an-api.md). Both are declared here so the example
makes its application-owned dependencies explicit.

<!-- sample: sign-in -->
```ts
import { Hono } from "hono";
import { DirectClient } from "@udibo/oauth2/client";
import {
  EncryptedCookieAuthRequestStorage,
  HonoBff,
  type SessionStore,
} from "@udibo/oauth2/hono/bff";
import type { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import { requestLogger } from "@udibo/oauth2/hono/log";
import type { Client } from "@udibo/oauth2/server";

declare const sessions: SessionStore;
declare const resourceServer: HonoResourceServer<{ client: Client; user: unknown }>;

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

const client = new DirectClient({
  issuer: required("AUTH_ISSUER"),
  clientId: required("AUTH_CLIENT_ID"),
  clientSecret: required("AUTH_CLIENT_SECRET"),
  redirectUri: required("AUTH_CALLBACK_URL"),
});

const bff = new HonoBff({
  client,
  sessionStore: sessions,
  authRequestStorage: new EncryptedCookieAuthRequestStorage({
    secret: required("AUTH_REQUEST_SECRET"),
  }),
  resourceServer,
  scope: required("AUTH_SCOPES"),
  defaultReturnTo: "/",
});

const app = new Hono();
app.use(requestLogger());
app.route("/auth", bff.routes());
app.use("/api/*", bff.protect());
app.get("/api/message", (c) => c.json({ message: "Authenticated" }));

export default app;
```

`AUTH_REQUEST_SECRET` is an app-generated high-entropy secret shared by every
instance of this application. It protects the pending state and PKCE verifier
across the redirect. Store it in your deployment's secret manager. The example
keeps the BFF's HTTPS cookie and CSRF defaults enabled.

Keep `EncryptedCookieAuthRequestStorage` for any deployment with more than one
instance. `MemoryAuthRequestStorageFactory` keeps pending sign-ins in its
process's memory, so a callback served by another instance fails with an
unknown `state`; pass it only for a single process, tests and local
development. That in-memory store is capped at 1000 pending sign-ins and evicts the oldest first,
so anonymous starts cannot exhaust memory, but a burst of them can push out
real users' sign-ins. The cookie store keeps each browser's pending sign-ins in
that browser, so one client cannot evict another's. See
[pending sign-in limits](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#pending-sign-in-limits).

Behind a TLS-terminating proxy, the BFF sees `http:` request URLs. It builds
the SSO-logout `post_logout_redirect_uri` from `AUTH_CALLBACK_URL`'s origin, so
that URI matches the `https` one you registered.

`requestLogger()` redacts every query value in its one line per request, including
callback `code` and `state`. Configure reverse proxies and tracing separately;
this middleware cannot redact logs emitted by other systems.

Use `bff.protect("read")` for a scope required throughout an API mount, or layer
`resourceServer.requireScope(...)` on individual routes after authentication.
Authentication alone does not check whether a user owns a specific record; that
authorization check belongs in your application.

For a separate API process, use `bff.proxy(fixedApiUrl, options)` and validate
tokens in that API. See
[the proxy example](protect-an-api.md#when-the-api-is-a-separate-service).

## Ask about permissions the token cannot answer

A token's claims answer for the organization it was issued in, as of when it
was issued. To check another organization or get a current answer, ask the
tenant's permission check endpoint with the caller's access token.

Ada wants to edit “Field notes” (`post-42`) at Northwind Press (`org-2`).
The app loads the post from trusted storage and checks both permissions in
the organization that owns it.

<!-- sample: check-permissions -->
```ts
import { checkPermissions, isUpstreamOAuth2Error } from "@udibo/oauth2/client";

async function checkPost(
  post: { id: string; organizationId: string },
  accessToken: string,
  fetch: typeof globalThis.fetch,
): Promise<string[]> {
  try {
    const { results } = await checkPermissions({
      endpoint: "https://northwind.example/api/check",
      accessToken,
      permissions: ["posts:write", "posts:delete"],
      resource: { type: "organization", id: post.organizationId },
      fetch,
    });
    return [
      `${post.id} write: ${results["posts:write"] ? "allowed" : "denied"}`,
      `${post.id} delete: ${results["posts:delete"] ? "allowed" : "denied"}`,
    ];
  } catch (error) {
    if (isUpstreamOAuth2Error(error) && error.extensions.error === "temporarily_unavailable") {
      return [`${post.id} check: temporarily unavailable`];
    }
    throw error;
  }
}
```

[Download the TypeScript example](https://www.udibo.com/examples/check-permissions/typescript.tar.gz).
With Node.js 22.18 or later, unpack the archive, run `npm ci --ignore-scripts`
in the project directory, then run `node main.ts` offline. The injected `fetch`
replays two responses without contacting a tenant.

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

The first response lets Ada write and denies deletion. The second check
receives HTTP 503. Leave the post unchanged and retry later. Other errors
propagate, including a `ServerError` if the answer names a different resource
or omits a permission.

## Connect the browser

```ts
import { BffClient } from "@udibo/oauth2/client";

const auth = new BffClient();
const session = await auth.getSession();
if (!session.isAuthenticated) {
  const { url } = await auth.login({ returnTo: "/" });
  location.assign(url);
}

const response = await auth.fetch("/api/message", { headers: { "x-csrf": "1" } });
```

`BffClient` adds the default CSRF header automatically. The example shows it explicitly. A custom fetch client must send the
same header on credentialed requests. Do not disable CSRF to make a browser
request work.

React apps can use `OAuth2Provider`, `useOAuth2`, and `RequireAuth` from
`@udibo/oauth2/react`; the
[React Router template](../../templates/react-router/README.md) shows that
wiring. A client-side guard controls rendering; your API still
requires server-side authorization.

The BFF's local logout ends the application session and attempts upstream token
revocation. Ending the identity provider's SSO session is a separate operation;
configure and verify that behavior for your application if you need it.

## Test server-side PKCE in TypeScript

This Node.js example runs in plain JavaScript and TypeScript.
`DirectClient` from `@udibo/oauth2/client` supports the authorization
code flow with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2)
on a Node.js server. Its `login` method stores a verifier and sends a
challenge in the browser URL. `handleAuthorizationCallback` takes the
pending record once and exchanges the code with the verifier.

### Run the Node.js client with PKCE

This test runs locally without a hosted account. The
[fake tenant](testing.md#an-app-built-on-a-udibo-identity-tenant) handles
discovery and both redirects in memory. This example registers a public
client to isolate the PKCE check. A confidential backend also authenticates
the client.

With Node.js 22.18 or later, run `npm install @udibo/oauth2`.
For JavaScript, save the program as `pkce.mjs` and run `node pkce.mjs`.
For TypeScript, save the same program as `pkce.mts` and run `node pkce.mts`.

```js
import assert from "node:assert/strict";
import {
  DirectClient,
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
} from "@udibo/oauth2/client";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://issuer.example";
const callback = "https://app.example/callback";
const tenant = await createFakeTenant({ issuer });
await tenant.addClient({ id: "web", redirectUris: [callback] });
await tenant.addUser({ id: "42", username: "ada" });
tenant.signInAs("42");

const pending = new MemoryAuthRequestStorage();
const client = new DirectClient({
  issuer,
  clientId: "web",
  redirectUri: callback,
  authRequestStorage: pending,
  refreshTokenStorage: new MemoryRefreshTokenStorage(),
  fetch: (input, init) => tenant.fetch(new Request(input, init)),
});
const login = await client.login({ scope: "openid" });
const query = new URL(login.url).searchParams;
assert.equal(query.get("code_challenge_method"), "S256");
assert.equal(query.get("code_challenge")?.length, 43);
assert.equal(query.has("code_verifier"), false);
assert.ok(pending.get(login.state));

const redirect = await tenant.fetch(new Request(login.url));
const location = redirect.headers.get("location");
assert.ok(location);
const result = await client.handleAuthorizationCallback(new URL(location).searchParams);
assert.ok(result.tokens.idToken);
assert.equal(pending.get(login.state), null);
console.log("S256 exchange complete");
```

Expect `S256 exchange complete`. The test checks that the verifier stays
out of the URL and the pending record disappears after the callback.
In a real app, bind the pending state to the initiating browser. Handle
the query only on your registered callback route and keep it out of
the logs. Use a separate token store for each session.

## Test the integration

Before pointing it at production:

- Complete sign-in and sign-out in a real browser with the registered callback.
- Verify unauthenticated requests receive `401` and insufficient scopes receive
  `403`.
- Expire an access token and check that a refresh preserves the session.
- Revoke the session and check that an in-flight refresh cannot restore it.
- Run `runSessionStoreContractTests` from `@udibo/oauth2/hono/bff/testing`
  against your store. Stateful updates must reject expired, missing, or revoked
  sessions.
- Confirm callbacks work when login and callback requests reach different
  application instances.

## Troubleshooting

| Symptom                               | Check                                                                                       |
| ------------------------------------- | ------------------------------------------------------------------------------------------- |
| Callback rejected before sign-in      | Exact callback registration: scheme, host, port, path, and query                            |
| `invalid_client`                      | Backend client ID/secret and whether this is the correct registration                       |
| Unknown state or missing login cookie | Shared pending-login storage, cookie attributes, and whether callback uses the same browser |
| Credentialed BFF request gets `403`   | CSRF header and same-origin request configuration                                           |
| Refresh gives `invalid_grant`         | Expiry or revocation; start a new login instead of retrying the credential indefinitely     |
| API rejects a token                   | Issuer, intended audience, token format, and required scopes                                |

See [environment configuration](https://github.com/udibo/oauth2/blob/main/docs/deploy-across-environments.md) and
[application deployment](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md) for the remaining app-side
setup. Tenant configuration — sign-in methods, organizations, permissions, and
webhooks — is covered in the
[Udibo Identity guides](https://www.udibo.com/docs/identity).
