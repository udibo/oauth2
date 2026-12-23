# Start OAuth sign-in with the Next.js App Router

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

## Check the two routes locally

Check the login and callback routes in a scratch directory outside `app/`.
Probe `/auth/session` before and after. Use Node.js 24.15 or later in the
24.x line, or Node.js 26.

```sh
npm install @udibo/oauth2 hono@4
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
