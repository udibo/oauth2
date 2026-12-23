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

Here the Node app connects to an issuer. If you need to issue tokens
to other apps yourself, see [Host an authorization server](host-an-authorization-server.md).

Try the complete trip from the Vue link to a signed-in page. Use
Node.js 24.15+ on the 24.x line or Node.js 26. Run
`npm install @udibo/oauth2 vue@3 hono@4 jsdom@30`, save this as
`start.mts` and run `node start.mts`. A local test issuer stands in for
the provider. The test uses [Hono requests in memory](https://hono.dev/docs/guides/testing)
and a cookie jar to simulate one browser visiting the Node app.

```ts
import assert from "node:assert/strict";
import { createSSRApp, h } from "vue";
import { renderToString } from "vue/server-renderer";
import { Hono } from "hono";
import { CookieJar } from "jsdom";
import { createFakeTenant } from "@udibo/oauth2/testing";
import { BffClient, DirectClient } from "@udibo/oauth2/client";
import {
  HonoBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";

const app = "https://app.example";
const issuer = "https://login.example";
const callback = app + "/auth/callback";
const tenant = await createFakeTenant({ issuer });
await tenant.addClient({ id: "web", redirectUris: [callback] });
await tenant.addUser({ id: "42", username: "ada" });
tenant.signInAs("42");

const server = new HonoBff({
  client: new DirectClient({
    clientId: "web",
    issuer,
    redirectUri: callback,
    fetch: (input, init) => tenant.fetch(new Request(input, init)),
  }),
  scope: "openid",
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
});
const routes = new Hono().route("/auth", server.routes());
const jar = new CookieJar();
async function visit(request: Request) {
  assert.equal(new URL(request.url).origin, app);
  const cookies = jar.getCookieStringSync(request.url);
  if (cookies) request.headers.set("cookie", cookies);
  const response = await routes.request(request);
  for (const value of response.headers.getSetCookie()) {
    jar.setCookieSync(value, request.url);
  }
  return response;
}

const client = new BffClient({
  endpoints: { baseUrl: app },
  fetch: (input, init) => visit(new Request(input, init)),
});
assert.equal((await client.getSession()).isAuthenticated, false);
const returnTo = "/reports?view=daily";
const { url } = await client.login({ returnTo });
const anchor = await renderToString(createSSRApp({
  render: () => h("a", { href: url }, "Sign in"),
}));
assert.match(anchor, /href="https:\/\/app\.example\/auth\/login\?/);
assert.equal(new URL(url).searchParams.get("return_to"), returnTo);

const redirect = await visit(new Request(url));
assert.equal(redirect.status, 302);
const location = redirect.headers.get("Location");
assert.ok(location);
const target = new URL(location);
assert.equal(target.origin + target.pathname, issuer + "/api/oauth2/authorize");
assert.equal(target.searchParams.get("redirect_uri"), callback);
assert.equal(target.searchParams.get("code_challenge_method"), "S256");
assert.equal(target.searchParams.has("return_to"), false);
const approved = await tenant.fetch(new Request(target));
const back = approved.headers.get("Location");
assert.ok(back);
const next = await visit(new Request(back));
assert.equal(next.status, 302);
assert.equal(next.headers.get("Location"), returnTo);

const session = await client.getSession();
assert.equal(session.isAuthenticated, true);
assert.equal(session.user?.sub, "42");
const page = await renderToString(createSSRApp({
  render: () => h("span", String(session.user?.sub)),
}));
assert.equal(page, "<span>42</span>");
console.log("Vue rendered the signed-in subject after the callback");
```

Expect `Vue rendered the signed-in subject after the callback`. The
backend receives `return_to` and remembers the reports page. The issuer
receives the registered callback in `redirect_uri`. After the backend
handles that callback, the same browser can load the session. The Vue
component needs only the field it displays.

The cookie jar and the two custom `fetch` functions belong to this test.
In a browser, use `BffClient` on your app's origin and let the browser
handle cookies. On the server, configure the real issuer and client
registration and use the network transport.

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
