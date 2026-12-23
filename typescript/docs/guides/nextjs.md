# Start OAuth sign-in with the Next.js App Router

Put the session, login and callback endpoints in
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

Use Node.js 22.18 or later. Install the packages for the two handlers.

```sh
npm install @udibo/oauth2 hono
```

Save the JavaScript example as `check.mjs` and run `node check.mjs`.
For TypeScript, save it as `check.mts` and use
`export function GET(request: Request): Response | Promise<Response> {`
for the handler declaration. Run `node check.mts`.

The test invokes the handlers in memory. No issuer account or running
Next.js app is needed.
The issuer URLs are fixed test inputs. The code stops before following
the browser redirect.

```js
import { Hono } from "hono";
import { DirectClient } from "@udibo/oauth2/client";
import {
  HonoBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";

const bff = new HonoBff({
  client: new DirectClient({
    clientId: "web",
    expectedIssuer: "https://issuer.example",
    redirectUri: "https://app.example/auth/callback",
    endpoints: {
      authorization: "https://issuer.example/authorize",
      token: "https://issuer.example/token",
      jwks: "https://issuer.example/jwks",
    },
  }),
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
  defaultReturnTo: "/",
});
const app = new Hono().route("/auth", bff.routes());

export const runtime = "nodejs";
/** @param {Request} request */
export function GET(request) {
  return app.fetch(request);
}
export const POST = GET;

// Test only. Keep these requests outside the route module.
const session = await GET(new Request("https://app.example/auth/session"));
const body = await session.json();
if (body.isAuthenticated !== false || body.user !== null) {
  throw new Error("Expected a signed-out session");
}
if (!session.headers.get("Cache-Control")?.includes("no-store")) {
  throw new Error("Session responses must stay private");
}
const login = await POST(
  new Request("https://app.example/auth/login", {
    method: "POST",
    headers: { Origin: "https://app.example" },
  }),
);
const redirect = new URL(login.headers.get("Location") ?? "");
if (
  redirect.origin + redirect.pathname !== "https://issuer.example/authorize" ||
  redirect.searchParams.get("redirect_uri") !==
    "https://app.example/auth/callback" ||
  redirect.searchParams.get("code_challenge_method") !== "S256"
) {
  throw new Error("Unexpected authorization redirect");
}
console.log(session.status, body.isAuthenticated, login.status);
```

Expect `200 false 302`. The session probe returns an anonymous result
with caching disabled. The login request redirects to the issuer,
including the exact callback URL and the S256 PKCE challenge method.
A 404 on both requests points to a path mismatch. A 302 to a different
callback points to the registered application or client configuration.

## Deploy the route

Copy only the code above the test comment into your route file. Keep the
requests and assertions in a separate test. Replace the test values and
in-memory stores before serving users.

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
