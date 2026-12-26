# Sign in and protect an API with the Next.js App Router

For OpenID Connect (OIDC) login, put the session, login and callback
endpoints in
`app/auth/[...path]/route.js` for JavaScript or `route.ts` for TypeScript.
Export `GET` and `POST` from that file.
The [Next.js Route Handler](https://nextjs.org/docs/app/api-reference/file-conventions/route)
receives a Web `Request`. Pass it to the same Hono app for both methods.
The backend for frontend (BFF) keeps the OAuth tokens on the server.

Use a [catch-all segment](https://nextjs.org/docs/app/api-reference/file-conventions/dynamic-routes)
because the BFF owns multiple paths under `/auth`. The prefix in
`app.route("/auth", ...)` must agree with the public path. Placing this file
in `app/api/auth/` or stripping `/auth` before forwarding changes which
requests reach the handlers.

[Run the full app in a browser](#run-the-full-app-in-a-browser) or use the
quick in-memory check below to debug route mounting.

## Check the two routes locally

Check the login and callback routes in a scratch directory outside `app/`.
Probe `/auth/session` before and after. Use Node.js 24.15 or later in the
24.x line, or Node.js 26.

```sh
npm install @udibo/oauth2 hono
npm install --save-dev jsdom@30
```

Save the program as `check.mjs` and run `node check.mjs`. For TypeScript,
save it as `check.mts`, change the handler declaration to
`export function GET(request: Request): Response | Promise<Response> {`
and run `node check.mts`. Install `@types/jsdom` for type checking.

The test calls both handlers in memory. A local issuer simulates a user
signing in. A cookie jar acts as one browser. You can run this without
a Next.js server or a provider account.

```js
import assert from "node:assert/strict";
import { Hono } from "hono";
import { CookieJar } from "jsdom";
import { DirectClient } from "@udibo/oauth2/client";
import {
  HonoBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";
import { createFakeTenant } from "@udibo/oauth2/testing";

// Test setup only. Keep this file outside app/.
const origin = "https://app.example";
const issuer = "https://issuer.example";
const callback = origin + "/auth/callback";
const tenant = await createFakeTenant({ issuer });
await tenant.addClient({ id: "web", redirectUris: [callback] });
await tenant.addUser({ id: "42", username: "ada" });
tenant.signInAs("42");

const bff = new HonoBff({
  client: new DirectClient({
    clientId: "web",
    issuer,
    redirectUri: callback,
    fetch: (input, init) => tenant.fetch(new Request(input, init)),
  }),
  scope: "openid",
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
  defaultReturnTo: "/",
});

// Route code. In the app, use your configured bff.
const app = new Hono().route("/auth", bff.routes());

export const runtime = "nodejs";
/** @param {Request} request */
export function GET(request) {
  return app.fetch(request);
}
export const POST = GET;

// Requests for the test only.
const wrong = await GET(new Request(origin + "/api/auth/callback"));
const empty = await GET(new Request(callback));
assert.equal(wrong.status, 404);
assert.equal(empty.status, 400);
assert.equal((await empty.json()).error, "invalid_request");

const sessions = origin + "/auth/session";
const before = await GET(new Request(sessions));
assert.equal(before.status, 200);
assert.equal((await before.json()).isAuthenticated, false);
assert.match(before.headers.get("Cache-Control") ?? "", /no-store/);

const login = await POST(new Request(origin + "/auth/login", {
  method: "POST",
  headers: { Origin: origin },
}));
assert.equal(login.status, 302);
const redirect = new URL(login.headers.get("Location") ?? "");
assert.equal(redirect.origin + redirect.pathname, issuer + "/api/oauth2/authorize");
assert.equal(redirect.searchParams.get("redirect_uri"), callback);
assert.equal(redirect.searchParams.get("code_challenge_method"), "S256");
assert.equal(redirect.searchParams.get("scope"), "openid");
const jar = new CookieJar();
for (const value of login.headers.getSetCookie()) {
  jar.setCookieSync(value, origin + "/auth/login");
}

const approval = await tenant.fetch(new Request(redirect));
assert.equal(approval.status, 302);
const back = new URL(approval.headers.get("Location") ?? "");
assert.equal(back.origin + back.pathname, callback);
const done = await GET(new Request(back, {
  headers: { cookie: jar.getCookieStringSync(callback) },
}));
assert.equal(done.status, 302);
assert.equal(done.headers.get("Location"), "/");
for (const value of done.headers.getSetCookie()) {
  jar.setCookieSync(value, callback);
}

const session = await GET(new Request(sessions, {
  headers: { cookie: jar.getCookieStringSync(sessions), "x-csrf": "1" },
}));
assert.equal(session.status, 200);
const body = await session.json();
assert.equal(body.isAuthenticated, true);
assert.equal(body.user.iss, issuer);
assert.equal(body.user.sub, "42");
const other = await GET(new Request(sessions));
assert.equal((await other.json()).isAuthenticated, false);
console.log(wrong.status, empty.status, login.status, done.status, body.user.sub);
```

Expect `404 400 302 302 42`.

- `404` means the Hono app has no route at `/api/auth/callback`.
- `400` means `/auth/callback` reached the handler without a code or state.
- Login redirects to the issuer with `openid` and S256 PKCE. The callback
  redirects back to `/`. Both responses have status `302`.
- The session now identifies user `42` at the expected issuer. An
  independent request without the browser's cookies remains signed out.

## Run the full app in a browser

Allow about 15 minutes. Start in an empty directory with Node 24.15 or
later on the 24.x line, npm and a POSIX shell. Use three terminals here.
This runs Next.js 16.5.3 locally. No account or deployment is needed.

```sh
umask 077
npm init -y
npm pkg set type=module
npm install --ignore-scripts @udibo/oauth2 hono@4.13.28 @hono/node-server@2.1.3 next@16.5.3 react@19.3.1 react-dom@19.3.1
mkdir -p api 'app/auth/[...path]' app/account app/api/orders
node -e "console.log('AUTH_CLIENT_SECRET=dev-secret'); console.log('SESSION_SECRET='+require('node:crypto').randomBytes(32).toString('hex'))" > .env.local
```

Keep `.env.local` and `idp.json` out of version control. Use this demo
secret only on loopback. Keep the session key stable across app instances.

Save as `idp.json`. The 15-second access token lets you exercise refresh.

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

In terminal one start the local provider.

```sh
npx --no-install udibo-oauth2 idp dev --config idp.json
```

Save as `api/index.mjs`. This server checks the JWT signature, issuer,
audience and scope independently of the browser session.

```js
import { serve } from "@hono/node-server";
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
serve({ fetch: api.fetch, hostname: "127.0.0.1", port: 3200 }, () => {
  console.log("Listening on http://127.0.0.1:3200");
});
```

In terminal two start the API.

```sh
node api/index.mjs
```

Save as `app/handlers.js`. Use the same Node handler for the page, the
auth routes and the protected API route. Each route checks access on the
server even if a request bypasses middleware.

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
const cookie = { secure: false, name: "orders_session" }; // Loopback HTTP only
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
/** @param {Request} request */
export function GET(request) {
  return app.fetch(request);
}
export const POST = GET;
```

In terminal three create the route files and start the production build.

```sh
echo 'export { GET, POST } from "../../handlers";' > 'app/auth/[...path]/route.js'
echo 'export { GET } from "./handlers";' > app/route.js
echo 'export { GET } from "../handlers";' > app/account/route.js
echo 'export { GET } from "../../handlers";' > app/api/orders/route.js
npx --no-install next build --webpack && npx --no-install next start -H 127.0.0.1 -p 3100
```

Visit <http://127.0.0.1:3100/>. Select **Sign in**, enter
`alice@example.com` and `password`, then wait 16 seconds on `/account`.
Select **Orders**. The BFF refreshes the token before proxying the
request to port 3200. Expect `{"client":"web-app","user":"user-alice"}`.
Select **Sign out**. Revisiting `/account` returns you to the start and
the orders route with the same CSRF header returns 401.

### Add Edge Middleware

Stop terminal three. Copy [middleware.js](https://github.com/udibo/oauth2/blob/main/typescript/examples/nextjs/middleware.js)
to the project root.
Next.js 16 deprecates this convention in favor of Node-based Proxy.
Use the middleware filename here specifically to exercise the Edge runtime.
It verifies the sealed cookie before forwarding the request. Token exchange
and authorization stay in the Node handlers.

Rebuild in terminal three and repeat the same steps. Check for
`X-Orders-Runtime: edge-runtime` on the page and orders responses.

```sh
npx --no-install next build --webpack && npx --no-install next start -H 127.0.0.1 -p 3100
```

Stop all three commands with Ctrl+C. The browser carries encrypted HttpOnly
cookies in this example. Copies sharing a key can read them but can race
during refresh, and a copied cookie can outlive logout. For immediate
revocation and one refresh across processes use shared server-side sessions
and refresh locking. Replace the middleware cookie check accordingly.
Restore HTTPS and secure cookies outside loopback.

## Deploy the route

Configure a `bff` for your app, import `Hono` and copy only the route
code from `const app` through `export const POST = GET;`. Keep the test
issuer, in-memory stores, cookie jar and test requests out of `app/`.

1. [Register the callback](use-udibo.md#what-you-need) for each environment.
   Configure the public HTTPS origin, including a port if needed. Set the
   issuer and confidential client credentials on the server. Never give a
   secret a [`NEXT_PUBLIC_` prefix](https://nextjs.org/docs/app/guides/environment-variables).
   Next.js can inline those values in a browser bundle.
2. [Configure the BFF](use-udibo.md#mount-the-bff) with persistent sessions and
   encrypted pending sign-in cookies. Give all instances the same encryption
   secret. With memory storage a callback on another instance loses the
   pending PKCE verifier, and a restart loses every session.
3. Forward cookies, query strings and `Set-Cookie` headers through your proxy.
   Keep login, callback and session responses out of shared caches. Verify
   the session changes after a real sign-in, then sign out and repeat the
   probe from a new browser session.

For a client component, [render React from the session](react.md#test-the-first-server-render).
[Authorize access to data on the server](protect-an-api.md) even when the
page hides signed-out controls.
