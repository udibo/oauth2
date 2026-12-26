# Sign in and protect an API on Cloudflare Workers

Run a browser app on port 3100 and an orders API on port 3200, both on
Cloudflare Workers through local Wrangler. A local Node identity provider on port 9000 signs the
access token. You need no account or deployment. Allow about 15 minutes.

## Set up

Start in an empty directory with a POSIX shell, Node 24 or later and npm.
These steps were tested with Wrangler 4.177.0. Use three terminals in
this directory. Keep the demo on loopback and use `127.0.0.1` throughout.

```sh
umask 077
npm init -y
npm install --ignore-scripts @udibo/oauth2 hono@5.0.5
npm install --save-dev --ignore-scripts wrangler@4.177.0
mkdir api app
node -e "console.log('AUTH_CLIENT_SECRET=dev-secret'); console.log('SESSION_SECRET='+require('node:crypto').randomBytes(32).toString('hex'))" > app/.dev.vars
```

This creates `app/.dev.vars` with a demo client secret and a random session
key. Keep that file and `idp.json` out of version control. Use this client
secret only with the local provider.

Wrangler reads `app/.dev.vars` when started in the app directory.
The app uses Node compatibility for `process.env`. Both commands enable
`fetch_redirect_error` so key retrieval can refuse redirects. Without it,
a callback can return 400 even after a successful login. Use Worker secret
bindings for deployed secrets. Do not put secrets in Wrangler's plain `vars`.

## Start the provider

Save as `idp.json`. The short access token lifetime makes the first orders
request exercise refresh. The audience identifies the API independently of its local URL.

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
  ],
  "accessTokenLifetime": 15
}
```

In terminal one run the following command. Wait for the provider to listen.

```sh
npx --no-install udibo-oauth2 idp dev --config idp.json
```

## Verify the token in the API

Save as `api/index.mjs`. The API checks the signature using the provider's
public keys, checks issuer and audience, then requires `orders:read`.

```js
import { Hono } from "hono";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";

const tokenService = new JwksTokenReader({
  issuer: "http://127.0.0.1:9000",
  audience: "https://api.example.com",
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) =>
    claims.sub && claims.sub !== claims.client_id ? { id: claims.sub } : undefined,
});
const resource = new HonoResourceServer({ services: { tokenService } });
const api = new Hono();
api.get("/orders", resource.protect("orders:read"), (c) => {
  const { client, user } = resource.getContext(c);
  return c.json({
    client: client.id,
    user: user && typeof user === "object" && "id" in user ? user.id : null,
  });
});
export default api;
```

In terminal two start the API.

```sh
npx --no-install wrangler dev api/index.mjs --local --port 3200 --compatibility-date 2026-12-17 --compatibility-flags=fetch_redirect_error
```

## Sign in through the app

Save as `app/index.mjs`. The backend for frontend (BFF) handles the
callback, refresh and proxy. Browser JavaScript receives the orders
response and never handles the bearer token.

```js
import process from "node:process";
import { Hono } from "hono";
import { DirectClient } from "@udibo/oauth2/client";
import {
  EncryptedCookieAuthRequestStorage,
  EncryptedCookieSessionStore,
  HonoBff,
} from "@udibo/oauth2/hono/bff";

const { AUTH_CLIENT_SECRET, SESSION_SECRET } = process.env;
if (!AUTH_CLIENT_SECRET || !SESSION_SECRET) throw new Error("Missing app secrets");
const client = new DirectClient({
  issuer: "http://127.0.0.1:9000",
  clientId: "web-app",
  clientSecret: AUTH_CLIENT_SECRET,
  redirectUri: "http://127.0.0.1:3100/auth/callback",
});
const keys = { secret: SESSION_SECRET, keyContext: "web-app-local" };
const cookie = { secure: false }; // Loopback HTTP only
const bff = new HonoBff({
  client,
  scope: "openid profile orders:read",
  cookie,
  sessionStore: new EncryptedCookieSessionStore(keys),
  authRequestStorage: new EncryptedCookieAuthRequestStorage({ ...keys, cookie }),
});
const app = new Hono();
app.route("/auth", bff.routes());
app.get("/", (c) =>
  c.html('<a href="/auth/login?return_to=/account">Sign in</a>'),
);
app.get("/account", async (c) => {
  c.header("Cache-Control", "no-store");
  if (!(await bff.readSession(c)).isAuthenticated) return c.redirect("/");
  return c.html(`<button>Orders</button><pre></pre>
    <a href="/auth/logout?return_to=/">Sign out</a>
    <script>
      document.querySelector("button").onclick = async () => {
        const response = await fetch("/api/orders", { headers: { "X-CSRF": "1" } });
        document.querySelector("pre").textContent = await response.text();
      };
    </script>`);
});
app.get("/api/orders", bff.proxy("http://127.0.0.1:3200", { stripPrefix: "/api" }));
export default app;
```

In terminal three start the app.

```sh
cd app && npx --no-install wrangler dev index.mjs --local --port 3100 --compatibility-date 2026-12-17 --compatibility-flags=nodejs_compat --compatibility-flags=fetch_redirect_error
```

Open <http://127.0.0.1:3100/> and select **Sign in**. Enter
`alice@example.com` and `password`. Select **Orders** and expect
`{"client":"web-app","user":"user-alice"}`. A direct visit to
<http://127.0.0.1:3200/orders> without a token returns 401. Select
**Sign out** and check that revisiting `/account` returns to sign-in.
Stop all three commands with Ctrl+C.

## When two copies run

Memory stores are wrong for Workers. A different isolate may handle the callback or the next request, and an isolate may disappear.
Here the browser carries pending sign-in data and the session in encrypted
HttpOnly cookies. Two copies of this app can read them with the same key
and key context. Give each deployment its own key. Use HTTPS and restore
secure cookies outside this loopback example.

Cookies have size limits. A copied cookie can outlive sign-out, and two
copies can race to refresh the same token. For immediate revocation or
one refresh across instances, use a shared server-side `SessionStore`
with `RefreshLockStore` and a stable session ID. Reread after locking
and reject writes from an expired lock holder. See the
[store tests](testing.md).
