# Quickstart: run auth for your application

Use `@udibo/oauth2` from JavaScript or TypeScript on Node.js. The npm
examples below run as plain JavaScript. They use local test data and need no
Udibo account, external database or email service.

- **[Call an API from a Node.js worker](#call-an-api-from-a-nodejs-worker)**
  uses client credentials. Run one file to see an API reject a token with
  the wrong scope and accept one with the right scope.
- **[Start from npm](#start-from-npm-no-account)** installs the published
  package, runs a local development identity provider, and signs a user in to a
  small Hono app you write. It takes a few minutes and uses nothing from this
  repository.
- **[Run the full example](#run-the-full-example-from-a-clone)** clones this
  repository and runs a larger workspace example with its own login pages, an
  authorization server, a BFF, and a protected API.

If you want Udibo to host sign-in, use
[the managed-service guide](guides/use-udibo.md). It requires a Udibo account,
which you can [create here](https://www.udibo.com/create-account).

## Start from npm, no account

Use Node.js 22 or later and npm. The local identity provider is for
development and CI only. It keeps users, sessions and tokens in memory
and loses them on exit. Its config file contains plaintext passwords.
To host authorization in production,
see [host authorization for your app](guides/host-an-authorization-server.md).

### Install

```sh
mkdir local-signin && cd local-signin
npm init -y
npm pkg set type=module
npm install @udibo/oauth2@latest hono @hono/node-server
```

`@latest` installs the current release. If a later release changes an option
used below, the [changelog](../CHANGELOG.md) says what moved.

### Configure the provider

Save this as `idp.json`. It seeds one client and one user, and pins the
provider's issuer and port. It is the only place those values are written: the
app below reads this same file, so the two cannot drift apart.

```json
{
  "port": 9000,
  "issuer": "http://127.0.0.1:9000",
  "clients": [
    {
      "id": "demo-app",
      "secret": "demo-secret",
      "redirectUris": ["http://127.0.0.1:3100/auth/callback"]
    }
  ],
  "users": [
    {
      "username": "alice@example.com",
      "password": "password",
      "claims": { "name": "Alice Example", "email": "alice@example.com" }
    }
  ]
}
```

### Write the app

Save this as `app.js`. It runs on the server. Keep `idp.json` and the
client secret out of the browser. The app reads `idp.json` from the
current directory. It takes the issuer and the first client's ID, secret
and callback URL from that file to configure `DirectClient`. Environment
variables can override these values for a compatible issuer. The client
discovers the issuer's endpoints. For a real registration, load
`AUTH_CLIENT_SECRET` from your secret store. Never commit the secret.

```js
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { html } from "hono/html";
import { DirectClient } from "@udibo/oauth2/client";
import { readFileSync } from "node:fs";
import {
  HonoBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";

/** @type {{ issuer: string, clients: { id: string, secret: string, redirectUris: string[] }[] }} */
const idp = JSON.parse(readFileSync("idp.json", "utf8"));
const registered = idp.clients[0];

const client = new DirectClient({
  issuer: process.env.AUTH_ISSUER ?? idp.issuer,
  clientId: process.env.AUTH_CLIENT_ID ?? registered.id,
  clientSecret: process.env.AUTH_CLIENT_SECRET ?? registered.secret,
  redirectUri: process.env.AUTH_CALLBACK_URL ?? registered.redirectUris[0],
});

const bff = new HonoBff({
  client,
  scope: "openid profile email",
  cookie: { secure: false },
  sessionStore: new MemorySessionStore(),
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
});

const app = new Hono();
app.route("/auth", bff.routes());

app.get("/", (c) =>
  c.html(html`<a href="/auth/login?return_to=/signed-in">Sign in</a>`),
);

app.get("/signed-in", (c) =>
  c.html(html`<!doctype html>
    <html lang="en">
      <head>
        <title>Opening your dashboard</title>
        <meta http-equiv="refresh" content="0;url=/dashboard" />
      </head>
      <body><a href="/dashboard">Continue to your dashboard</a></body>
    </html>`),
);

app.get("/dashboard", async (c) => {
  c.header("Cache-Control", "private, no-store");
  const session = await bff.readSession(c);
  if (!session.isAuthenticated) {
    return c.redirect("/auth/login?return_to=/signed-in");
  }
  return c.html(html`
    <h1>Hello, ${session.user?.name}</h1>
    <a href="/auth/logout?return_to=/">Sign out</a>
  `);
});

serve(
  { fetch: app.fetch, hostname: "127.0.0.1", port: Number(process.env.PORT ?? 3100) },
  ({ port }) => console.log(`Listening on http://127.0.0.1:${port}`),
);
```

`bff.routes()` mounts `/auth/login`, `/auth/callback`, `/auth/logout`, and
`/auth/session`. The dashboard is a server-rendered page behind the session
cookie, so it asks the BFF who is signed in with `bff.readSession(c)` and checks
`isAuthenticated`. The callback returns to `/signed-in`, a public page on your
app’s origin. That page opens the dashboard automatically, or you can follow
its link. The default `SameSite=Lax` session cookie would also ride a redirect
straight from the callback; starting the navigation on the app’s own page keeps
the flow working if you set `cookie.sameSite` to `"Strict"`, which the browser
leaves off any request that follows a navigation from another site. The memory stores and `secure: false` cookies suit plain-HTTP
local development only.

### Run it

Start the provider in one terminal and the app in another:

```sh
npx udibo-oauth2 idp dev --config idp.json
node app.js
```

For TypeScript, save the same example as `app.ts` and run `node app.ts`
with Node.js 22.18 or later. The project uses ES modules in both cases.

Open <http://127.0.0.1:3100/>, select **Sign in**, and enter
`alice@example.com` / `password` on the provider's page. You land on
`/dashboard` showing "Hello, Alice Example". Opening `/dashboard` with no
session sends you through the same sign-in. Stop each process with Ctrl+C.

Selecting **Sign out** ends the app's session. The link is a `GET`, which the
BFF accepts only for same-origin browser navigations: a scripted `GET` with no
`Sec-Fetch-Site`, `Origin`, or `Referer` header gets 403. For production, sign
out with a `POST` that carries the `x-csrf: 1` header, which the BFF's own
documentation describes as the stronger path. The provider keeps its own
browser session, so the next sign-in completes without asking for a password
again. To see the sign-in page again, also open <http://127.0.0.1:9000/logout>.

To add a sign-in button to this app, [build a React account page
in JavaScript or TypeScript](guides/react.md#run-a-react-login-example-in-javascript).
It uses the same provider and callback URL.

### Use `127.0.0.1` everywhere

Open the app at `127.0.0.1`, not `localhost`. A redirect URI is compared exactly
against the client's registered list, except that a loopback IP literal such as
`http://127.0.0.1` matches on any port (RFC 8252 §7.3), and `localhost` is a
different host from `127.0.0.1`. The provider's issuer, the registered redirect
URI, the app's `redirectUri`, and the address in your browser then all name the
same host. Browsing the app at `localhost` while the redirect URI says
`127.0.0.1` ends in a 400 at `/auth/callback`, because the browser stored the
pending sign-in on one host and returns on the other. The provider's own
[issuer and port pairing](guides/run-a-local-identity-provider.md#pair-an-app-with-the-provider)
explains each value.

### Moving to a hosted OpenID Connect issuer

Register a confidential web application with the hosted issuer. To try it with
the app still running locally, register the callback
`http://127.0.0.1:3100/auth/callback` and open the app at
`http://127.0.0.1:3100/`. Set the four environment variables below and restart
the app with `node app.js` or `node app.ts`. Select **Sign in** and sign in as a
user of that issuer. On the first return, the app opens `/dashboard` and
greets the signed-in user.

| Setting              | Local provider                        | Hosted issuer                                          |
| -------------------- | ------------------------------------- | ------------------------------------------------------ |
| `AUTH_ISSUER`        | `http://127.0.0.1:9000`               | The issuer URL your provider publishes, copied exactly |
| `AUTH_CLIENT_ID`     | `demo-app`                            | The client ID of your registration                     |
| `AUTH_CLIENT_SECRET` | `demo-secret`                         | The registration’s secret, kept in your secret store   |
| `AUTH_CALLBACK_URL`  | `http://127.0.0.1:3100/auth/callback` | The app’s exact registered callback URL                |

The sample requests `openid profile email` in the BFF options. Choose only
scopes your registration allows.

Before production, also replace what the local path leaves in memory or
disabled:

- Swap `MemoryAuthRequestStorageFactory` for `EncryptedCookieAuthRequestStorage`,
  which takes a `secret` shared by every instance.
- Swap `MemorySessionStore` for a persistent `SessionStore` shared by every
  instance, or for the stateless `EncryptedCookieSessionStore`, which also takes
  a `secret` (a list, to rotate it). Give each store a secret of its own, kept
  in your secret store and never shared with another app or deployment, and
  set `keyContext` on both to the app's client id or origin
  ([choosing the BFF's stores](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#choosing-the-bffs-stores)).
- Remove `cookie: { secure: false }` from the BFF options so the HTTPS defaults
  apply.

Sign-out against a hosted issuer can also end the issuer's session. Set
`rpInitiatedLogout: true` on the BFF; it works when the issuer's discovery
document advertises an `end_session_endpoint`, and the post-logout redirect URI
(your app's return URL) must be registered with the issuer. The
[environments guide](https://github.com/udibo/oauth2/blob/main/docs/deploy-across-environments.md) keeps these values
together per environment, and the
[deployment guide](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md) and
[checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md) cover the rest.

## Run the full example from a clone

Install Node.js 26, [pnpm](https://pnpm.io/installation), and Git,
then check out the public package repository. The TypeScript package lives in
its `typescript/` directory, and the example is a workspace member
that uses the package's built output, so build once before starting it:

```sh
git clone https://github.com/udibo/oauth2.git
cd oauth2/typescript
pnpm install
pnpm build
pnpm --filter example-app-with-own-auth start
```

Open <http://localhost:8001/>. Use `user` / `password` for the regular demo
user, or `admin` / `password` to exercise the admin scope. These credentials and
all in-memory data belong only to this local demo.

## Follow a sign-in

1. Select **Sign in**. The browser visits the BFF's login route, which starts an
   authorization-code flow with state and PKCE.
2. Enter a demo user's credentials at the app's login page.
3. Review the consent page. The example limits the requested scopes to the
   user's allowed scopes.
4. The callback exchanges the code on the server and creates an HttpOnly session
   cookie. Access and refresh tokens stay in the BFF.
5. Call the API from the homepage. Requests without a session are rejected; the
   regular user cannot call the admin-scoped endpoint.
6. Sign out and confirm the protected request is rejected again.

The example also has signup, password reset, and email-verification pages.
Delivery hooks print links to the terminal in place of sending mail. Restarting
the process resets users, sessions, codes, and tokens.

## Read the implementation

Start with the [example README](../examples/hono/app-with-own-auth/README.md),
then follow these files:

| File                                                                        | What to learn                                            |
| --------------------------------------------------------------------------- | -------------------------------------------------------- |
| [oauth2/server.ts](../examples/hono/app-with-own-auth/oauth2/server.ts)     | Clients, grants, token storage, and BFF configuration    |
| [main.ts](../examples/hono/app-with-own-auth/main.ts)                       | Endpoint mounting, session lookup, and consent decisions |
| [oauth2/identity.ts](../examples/hono/app-with-own-auth/oauth2/identity.ts) | Login, reset, verification, and delivery hooks           |
| [sessions.ts](../examples/hono/app-with-own-auth/sessions.ts)               | The example's application session                        |
| [main.test.ts](../examples/hono/app-with-own-auth/main.test.ts)             | Successful flows and refused requests                    |

Run its tests from the `typescript/` directory:

```sh
pnpm --filter example-app-with-own-auth test
```

## Call an API from a Node.js worker

For a service that calls another service without a signed-in person,
try client credentials. This Node.js example gives a worker two different
tokens. The API requires `reports:read` on both requests.

Use Node.js 22 or later and npm. In an empty directory, install the
package for this JavaScript example.

```sh
npm init -y
npm install @udibo/oauth2
```

Save the program as `worker.mjs`. Node treats `.mjs` files as ES modules.
The custom fetch function routes requests to the API or the test issuer
in memory. The issuer and API share a token store.

```js
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { DirectClient } from "@udibo/oauth2/client";
import { Scope } from "@udibo/oauth2/server";
import { ResourceServer } from "@udibo/oauth2/server/resource";
import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const reports = "https://api.example/reports";
const secret = randomUUID();
const worker = { id: "worker", grants: ["client_credentials"] };
const fixture = await createMemoryAuthorizationServer({
  issuer,
  clients: [{ client: worker, secret }],
  scopesSupported: ["reports:read", "reports:export"],
});
const api = new ResourceServer({
  services: { tokenService: fixture.services.tokenService },
});

const client = new DirectClient({
  clientId: worker.id,
  clientSecret: secret,
  issuer,
  async fetch(input, init) {
    const request = new Request(input, init);
    if (request.url !== reports) return fixture.fetch(request);
    try {
      const { client } = await api.authenticate(request, new Scope("reports:read"));
      return Response.json({ caller: client.id });
    } catch (error) {
      return api.handleAuthError(error);
    }
  },
});

await client.getClientCredentialsToken({ scope: "reports:export" });
const denied = await client.fetch(reports);
assert.equal(denied.status, 403);
assert.match(denied.headers.get("www-authenticate") ?? "", /insufficient_scope/);
await client.getClientCredentialsToken({ scope: "reports:read" });
const answer = await client.fetch(reports);
assert.equal(answer.status, 200);
assert.deepEqual(await answer.json(), { caller: "worker" });
console.log(denied.status, answer.status);
```

Run the worker from the same directory.

```sh
node worker.mjs
```

Expect `403 200`. The first token allows exports only. The second allows
reading reports. `client.fetch` supplies the access token on each request
and the API returns the authenticated client ID.

For TypeScript, save the same file as `worker.mts` and run
`node worker.mts` with Node.js 22.18 or later. Node runs the file without
checking types. For a strict type check, install `typescript` and `@types/node`
as development dependencies. Include `node` in the compiler's `types` list
so it can resolve `node:assert/strict` and `node:crypto` here.

Keep the client secret on the worker. In a deployed system, restrict the
scopes each client can request at the issuer. For an API with a separate
token store, [choose a token reader](guides/protect-an-api.md). To check
an issuer's signing keys, [test OpenID Connect discovery](guides/host-an-authorization-server.md#test-oidc-discovery-and-key-rotation-in-nodejs).

## Start your own application

For an existing Hono app, use
[host authorization for your app](guides/host-an-authorization-server.md) and
[add login](guides/add-login.md). They explain which interfaces your database
must implement and how to connect your existing session and login pages.

For an Express server, [test the OAuth2 token
endpoint](guides/express.md#test-the-express-token-endpoint).
Register the token handler before `express.urlencoded()` so it can
read the original form body.

For a new React app, start with the
[React Router template](../templates/react-router/README.md). For an API without
a browser frontend, use [protect an API](guides/protect-an-api.md).

Before deployment, replace the demo stores, credentials, console delivery, and
local HTTP settings. Follow the
[deployment guide](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md) and
[checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md); the demo is not a production
configuration.
