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
