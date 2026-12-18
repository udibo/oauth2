# Render a Vue 3 app from an OAuth session

For Vue server-side rendering (SSR) with a Node backend, let the
[backend handle the OAuth redirect and token exchange](use-udibo.md#put-the-bff-on-your-apps-origin).
Create a Vue app for each HTTP request and provide the current session
to that app. A shared session object at module scope can put one
person's account details in another person's HTML.

## Render two requests together

Install `@udibo/oauth2` and `vue@3` in a clean directory. Save this
example as `vue.mts` and run `node vue.mts` with Node.js 22.18 or later.
The example uses Vue's [server renderer](https://vuejs.org/guide/scaling-up/ssr.html)
and [provide and inject](https://vuejs.org/guide/components/provide-inject.html).
The first session probe succeeds. The second receives a 401. The
substitute transport keeps both requests in memory.

```ts
import { createSSRApp, h, inject, type InjectionKey } from "vue";
import { renderToString } from "vue/server-renderer";
import { BffClient, type SessionState } from "@udibo/oauth2/client";

const sessionKey: InjectionKey<SessionState> = Symbol("session");
const Account = {
  setup() {
    const session = inject(sessionKey);
    if (!session) throw new Error("Missing request context");
    const name = session.user?.name;
    const label = typeof name === "string" ? name : "Account";
    return () => h("span", session.isAuthenticated ? label : "Sign in");
  },
};

async function page(reply: Response) {
  let probe: Request | undefined;
  const client = new BffClient({
    endpoints: { baseUrl: "https://app.example" },
    fetch: async (input, init) => {
      probe = new Request(input, init);
      return reply;
    },
  });
  const session = await client.getSession();
  if (
    probe?.url !== "https://app.example/auth/session" ||
    probe.headers.get("x-csrf") !== "1"
  ) {
    throw new Error("Unexpected session request");
  }
  const app = createSSRApp(Account);
  app.provide(sessionKey, session);
  return renderToString(app);
}

const pages = await Promise.all([
  page(
    Response.json({ isAuthenticated: true, user: { sub: "42", name: "Ada" } }),
  ),
  page(new Response(null, { status: 401 })),
]);
console.log(pages.join(" "));
```

Expect `<span>Ada</span> <span>Sign in</span>`. A 401 from the session
endpoint gives `BffClient` a signed-out state. If either result is
unexpected, check that the provider belongs to the current Vue app
and the request reached the intended session endpoint. A failed session
probe can also leave the UI signed out.

## Start OpenID Connect sign-in from a Vue page

Send the browser to your Node backend's login route. Let that route send
the browser to the issuer. The issuer redirects to the backend callback
after sign-in. The backend can then send the visitor to the Vue route
they originally wanted.

Try the link and the first redirect locally. Use Node.js 22.18 or later and run
`npm install @udibo/oauth2 vue@3 hono@4`. Save the program as `start.mts`
and run `node start.mts`. The app renders a normal link. A
[Hono request in memory](https://hono.dev/docs/guides/testing)
tests what the server returns when a visitor follows that link.

```ts
import assert from "node:assert/strict";
import { createSSRApp, h } from "vue";
import { renderToString } from "vue/server-renderer";
import { Hono } from "hono";
import { BffClient, DirectClient } from "@udibo/oauth2/client";
import {
  HonoBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";

const app = "https://app.example";
const issuer = "https://login.example";
const callback = app + "/auth/callback";
const server = new HonoBff({
  client: new DirectClient({
    clientId: "web",
    expectedIssuer: issuer,
    redirectUri: callback,
    endpoints: {
      authorization: issuer + "/authorize",
      token: issuer + "/token",
      jwks: issuer + "/jwks",
    },
  }),
  scope: "openid",
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
});
const routes = new Hono().route("/auth", server.routes());
const client = new BffClient({ endpoints: { baseUrl: app } });
const returnTo = "/reports?view=daily";
const { url } = await client.login({ returnTo });
const anchor = await renderToString(createSSRApp({
  render: () => h("a", { href: url }, "Sign in"),
}));
assert.match(anchor, /href="https:\/\/app\.example\/auth\/login\?/);
assert.equal(new URL(url).searchParams.get("return_to"), returnTo);

const redirect = await routes.request(url);
assert.equal(redirect.status, 302);
const location = redirect.headers.get("Location");
assert.ok(location);
const target = new URL(location);
assert.equal(target.origin + target.pathname, issuer + "/authorize");
assert.equal(target.searchParams.get("redirect_uri"), callback);
assert.equal(target.searchParams.get("code_challenge_method"), "S256");
assert.equal(target.searchParams.has("return_to"), false);
console.log(new URL(url).pathname, redirect.status, target.pathname);
```

Expect `/auth/login 302 /authorize`. The app sends `return_to` to
its own backend. Only the registered backend URL goes in `redirect_uri`.
The test inspects the redirect and stops before contacting the issuer.

For deployment, use an ordinary link for the full-page navigation, keep
the issuer and app origins in trusted configuration and preserve the
session across backend instances. Send `/auth/callback` to the
[backend handler](use-udibo.md#mount-the-bff) before the Vue history
fallback. After the browser returns, read the session again to decide
which page to render.

## Forward the right session

1. In the browser, `BffClient` sends credentials with the session probe.
   A server-side fetch has no browser cookie jar. On a Node server,
   read the incoming request's session locally when possible. With
   `HonoBff`, use `bff.readSession(c)` in the request handler.
2. If the backend is separate, forward only the required session cookie
   to a fixed, trusted backend origin. Preserve its CSRF checks. Do not
   derive that destination from a request header or a query parameter.
3. Keep the same session fields for the first client render. Serialize
   only the UI data you need with the framework's safe state serializer.
   Keep tokens on the backend and send personalized HTML with
   `Cache-Control: private, no-store`.
4. [Enforce permissions in the API](protect-an-api.md). A Vue component
   that hides a control cannot prevent a request to the API.
