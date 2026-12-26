# Add sign-in to Express

Use an OpenID Connect issuer to sign users in to an Express 4 or 5 app.
The browser gets an HttpOnly session cookie. Express exchanges the authorization
code and keeps the tokens on the server. For Hono, see [Mount the BFF](use-udibo.md#mount-the-bff).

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
