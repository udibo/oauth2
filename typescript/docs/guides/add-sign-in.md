# Add sign-in to Express

Use an OpenID Connect issuer to sign users in to an Express 4 or 5 app.
The browser gets an HttpOnly session cookie. Express exchanges the authorization
code and keeps the tokens on the server. For Hono, see [Mount the BFF](use-udibo.md#mount-the-bff).

For a complete example without a hosted account, [run locally](#run-locally).

## Configure a hosted issuer

Register a confidential client with the exact HTTPS callback URL
`https://app.example.com/auth/callback`. Set `AUTH_ISSUER`, `AUTH_CLIENT_ID`
and `AUTH_CLIENT_SECRET` in the server environment. Install the package alongside
Express with `npm install express @udibo/oauth2`. TypeScript apps can use their
usual Express types.

If your issuer signs ID tokens with Ed25519, as Better Auth does by default,
set `idTokenAlgorithms: ["EdDSA"]` in the `DirectClient` options below.
This replaces the default list (`ES256` and `RS256`) and requires Ed25519
support in Web Crypto. The issuer must publish its Ed25519 public key.

## Mount the routes and protect a page

Save the following as `app.mts` and import the default export from your
server entry point. Call `app.listen` there. The example assumes HTTPS at
the public origin.

```ts
import express from "express";
import { DirectClient } from "@udibo/oauth2/client";
import {
  ExpressBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/express/bff";

const app = express();
const bff = new ExpressBff({
  client: new DirectClient({
    issuer: process.env.AUTH_ISSUER!,
    clientId: process.env.AUTH_CLIENT_ID!,
    clientSecret: process.env.AUTH_CLIENT_SECRET!,
    redirectUri: "https://app.example.com/auth/callback",
  }),
  scope: "openid profile",
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
});

app.use("/auth", bff.routes());
app.get("/", bff.readSession(), (_req, res) => {
  res.send(bff.getSession(res).isAuthenticated
    ? '<a href="/account">Account</a>'
    : '<a href="/auth/login?return_to=/account">Sign in</a>');
});
app.get("/account", bff.requireSession(), (_req, res) => {
  res.json({ user: bff.getSession(res).user });
});
app.use("/api", bff.proxy("https://api.example.com", { stripPrefix: "/api" }));
export default app;
```

Visiting `/account` starts sign-in and returns the visitor to that page.
Both page middlewares accept only GET and HEAD. They set private, no-store
caching and expose token-free state through the same BFF instance. They
do not refresh tokens. For writes, use the proxy or configure a resource
server and use `bff.protect()` with the required scope.

The router serves login, callback, session and logout under `/auth`, plus
back-channel logout when configured. If you mount it at `/shop/auth`, set
`paths.basePath` to that prefix and each endpoint path to its full public
path, such as `/shop/auth/callback`. Register that callback at the issuer.
Behind a TLS proxy, trust only the proxy's address, preserve the original
Host and overwrite forwarded headers. A forwarded hostname that disagrees
with Host gets a 400. Keep callback query strings and cookies out of logs.

## Call a separate API

Mount the proxy **before** body parsers. From a page on the same origin, call
the API through the mounted path with the CSRF header.

```js
const response = await fetch("/api/orders", { headers: { "x-csrf": "1" } });
if (!response.ok) throw new Error("Could not load orders");
const orders = await response.json();
```

Express calls `https://api.example.com/orders` with the session access token.
The proxy ignores inbound bearer credentials and refreshes an expiring token.
Keep the upstream URL fixed in server configuration. Only expose API paths
the browser should be able to call. The API must authorize each operation.

## Choose storage and hooks

The memory stores above serve a single process and lose state on restart.
For multiple instances, use a shared session store and shared pending sign-ins,
or use the encrypted cookie stores. A copied encrypted session cookie can
survive sign-out. See [BFF sessions](../../../docs/known-limitations.md#bff-sessions).

```ts
import { EncryptedCookieAuthRequestStorage } from "@udibo/oauth2/express/bff";
const authRequestStorage = new EncryptedCookieAuthRequestStorage({
  secret: process.env.AUTH_REQUEST_SECRET!,
  keyContext: "https://app.example.com",
});
```

Use a high-entropy secret shared across instances. Custom storage implements
`forRequest(req, res)`. A shared store can use `{ forRequest: () => storage }`.
For multi-origin deployments, `resolveOrigin(req)` must choose from trusted
origins. To customize a refusal, return a web `Response` from
`onCallbackError(req, error)`. Avoid sending upstream error details to users.
An unexpected rejection reaches the Express error handler on both majors.


## Run locally

Use Node.js 22.18 or later. In an empty directory run
`npm install express @udibo/oauth2`. For Express 4, use `express@4` in
that command. This standalone example replaces the hosted setup above.

Save this development-only configuration as `idp.json`. The provider and
the app read the same callback URL. Use `127.0.0.1` throughout so the
browser returns the pending sign-in cookie to the same host.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "consent": "auto",
  "scopesSupported": [
    "openid",
    "profile",
    "email",
    "orders:read"
  ],
  "clients": [
    {
      "id": "web-app",
      "secret": "dev-secret",
      "redirectUris": [
        "http://127.0.0.1:3100/auth/callback"
      ],
      "accessTokenFormat": "jwt",
      "audience": "https://api.example.com"
    }
  ],
  "users": [
    {
      "id": "user-alice",
      "username": "alice@example.com",
      "password": "password",
      "claims": {
        "name": "Alice Example",
        "email": "alice@example.com"
      }
    }
  ]
}
```

Start the [local identity provider](run-a-local-identity-provider.md) with
`npx udibo-oauth2 idp dev --config idp.json`. Keep it running. In the same
directory save the following as `local.mjs`. It starts the app on port 3100
and a separate API on port 3200. The API verifies the JWT's issuer, audience
and scope. The audience is an identifier, independent of the proxy target.

```js
import express from "express";
import { DirectClient } from "@udibo/oauth2/client";
import {
  ExpressBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/express/bff";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";
import { ExpressResourceServer } from "@udibo/oauth2/express/resource-server";
import { readFileSync } from "node:fs";
const idp = JSON.parse(readFileSync("idp.json", "utf8"));
const registered = idp.clients[0];
const client = new DirectClient({
  issuer: idp.issuer,
  clientId: registered.id,
  clientSecret: registered.secret,
  redirectUri: registered.redirectUris[0],
});
const bff = new ExpressBff({
  client,
  scope: "openid profile orders:read",
  cookie: { secure: false },
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
});
const app = express();
app.use("/auth", bff.routes());
app.get("/", bff.readSession(), (_req, res) => {
  res.send(
    bff.getSession(res).isAuthenticated
      ? '<a href="/account">Account</a>'
      : '<a href="/auth/login?return_to=/account">Sign in</a>',
  );
});
app.get("/account", bff.requireSession(), (_req, res) => {
  res.send('<a href="/auth/logout?return_to=/">Sign out</a>');
});
app.use("/api", bff.proxy("http://127.0.0.1:3200", { stripPrefix: "/api" }));
app.listen(3100, "127.0.0.1");
const tokenReader = new JwksTokenReader({
  issuer: idp.issuer,
  audience: "https://api.example.com",
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) =>
    claims.sub && claims.sub !== claims.client_id
      ? { id: claims.sub }
      : undefined,
});
const resourceServer = new ExpressResourceServer({
  services: { tokenService: tokenReader },
  realm: "Example API",
});
const api = express();
api.get("/orders", resourceServer.protect("orders:read"), (_req, res) => {
  const { client, user } = resourceServer.getContext(res);
  res.json({
    client: client.id,
    user: user && typeof user === "object" && "id" in user ? user.id : null,
  });
});
api.listen(3200, "127.0.0.1");
```

In a second terminal run `node local.mjs`. Open
<http://127.0.0.1:3100/account> and sign in as `alice@example.com` with
password `password`. On the account page run the [fetch example](#call-a-separate-api)
in the browser console and inspect `orders`. Expect
`{"client":"web-app","user":"user-alice"}`. The browser never needs the token.

Select **Sign out** on that page. The link uses a same-origin navigation
to end the app session. The provider still has its own session, so visiting
`/account` again can sign you straight back in. To see the password form
again, also visit <http://127.0.0.1:9000/logout> after signing out.

Use `cookie: { secure: false }` only for local HTTP. For deployment restore
the HTTPS default, replace the demo credentials and follow the storage
guidance above.
