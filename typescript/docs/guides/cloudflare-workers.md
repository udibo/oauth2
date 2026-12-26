# Sign in and protect an API on Cloudflare Workers

Run a browser app on port 3100 and an orders API on port 3200, both on
Cloudflare Workers through local Wrangler. A local Node identity provider on port 9000 signs the
access token. You need no account or deployment. Allow about 20 minutes.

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

Copy [sessions.mjs](https://github.com/udibo/oauth2/blob/main/typescript/examples/cloudflare-workers/sessions.mjs)
and [wrangler.json](https://github.com/udibo/oauth2/blob/main/typescript/examples/cloudflare-workers/wrangler.json)
into `app/`. The binding is private to the Worker. Never expose the object
handler as a public route. For an existing Wrangler project, add the
`SESSIONS` binding and a new migration with an unused tag and
`new_sqlite_classes` set to `["SessionObject"]`.

Copy [index.mjs](https://github.com/udibo/oauth2/blob/main/typescript/examples/cloudflare-workers/index.mjs)
into `app/`. The backend for frontend (BFF) handles the
callback, refresh and proxy. Browser JavaScript receives the orders
response and never handles the bearer token. The entry point exports
`SessionObject`, reads the `SESSIONS` binding from `env` and passes
`new DurableSessions(env.SESSIONS)` as the BFF session store.

In terminal three start the app.

```sh
cd app && npx --no-install wrangler dev --local --port 3100
```

Open <http://127.0.0.1:3100/> and select **Sign in**. Enter
`alice@example.com` and `password`. Select **Orders** and expect
`{"client":"web-app","user":"user-alice"}`. A direct visit to
<http://127.0.0.1:3200/orders> without a token returns 401. Select
**Sign out** and check that revisiting `/account` returns to sign-in.
Stop all three commands with Ctrl+C.

## When two copies run

Memory stores are wrong for Workers. A different isolate may handle the callback or the next request, and an isolate may disappear.
Use the [copyable Durable Object example](https://github.com/udibo/oauth2/blob/main/typescript/examples/cloudflare-workers/sessions.mjs)
above. KV is unsuitable because two readers can both see an unspent value
before either write becomes visible, and KV has no atomic compare-and-set.

The browser holds a random session ID. Each ID addresses one SQLite-backed
object holding the session and its refresh lease. Reads reject expired
sessions immediately and an alarm removes the record after 14 days.
Sign-out deletes the record. A separate instance of the same class holds a
ten-minute marker per pending state. A callback needs both the encrypted
browser cookie and an atomic claim on that marker. All copies must share
the namespace, cookie key and key context. Use HTTPS and secure cookies
outside loopback.

Keep `SessionClient` paired with `DurableSessions`. The client records
its intent before contacting the provider. If the app stops after the
provider answers but before saving the new token, the user must sign in
again because the old refresh token is never retried. This conservative
choice can also end a session on a network failure. Use a provider that
rotates refresh tokens. This example has no subject index for back-channel logout.

## Cost

Local Wrangler needs no Cloudflare account or payment. As of December 26,
2026, SQLite-backed Durable Objects qualify for Workers Free. The daily
allowances include 100,000 object requests, 13,000 GB-s of duration,
5 million rows read and 100,000 rows written, plus 5 GB total storage.
One sign-in uses multiple operations. Lock polling and alarms count too.
Workers Paid starts at USD 5 per account per month with usage charges
above the included amounts. See Cloudflare's [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)
and [Workers plans](https://developers.cloudflare.com/workers/platform/pricing/).
