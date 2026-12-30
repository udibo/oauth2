# Use authentication in React

For OpenID Connect (OIDC) sign-in in React, put `OAuth2Provider` above
your routes. Components read the current user through `useOAuth2()`.
[Choose where the callback runs](#choose-the-callback-route-in-react)
before protecting any routes.

If you have a backend, use `BffClient` to keep tokens on the server.
Mount the backend using [the integration guide](use-udibo.md) or the
[app-owned authorization example](../../examples/hono/app-with-own-auth/README.md).

## Run a React login example in JavaScript

Add a public account page to the [local Node.js app](../quickstart.md#start-from-npm-no-account).
React shows the current user. The backend for frontend (BFF) handles
`/auth/callback` and keeps the OAuth tokens on the server. The same
component works in a TypeScript project.

Follow the quickstart through **Write the app**. Use the local test
provider and its example configuration. In that directory, run
`npm install react@19 react-dom@19` and `npm install -D esbuild`.

### Serve the page from Node.js

Save this as `account-routes.js`. Serve only the page and its compiled
script. Serving the whole directory would expose `idp.json`.

```js
import { readFileSync } from "node:fs";
import { Hono } from "hono";
import { html } from "hono/html";

export const accountRoutes = new Hono();
accountRoutes.get("/account", (c) =>
  c.html(html`<!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>Your account</title>
        <script defer src="/account.js"></script>
      </head>
      <body>
        <main id="root"></main>
        <noscript>This account page needs JavaScript.</noscript>
      </body>
    </html>`),
);
accountRoutes.get("/account.js", (c) =>
  c.body(readFileSync("account.js", "utf8"), 200, {
    "Content-Type": "text/javascript; charset=utf-8",
  }),
);
```

In `app.js`, add `import { accountRoutes } from "./account-routes.js";`
to the imports. Just after `app.route("/auth", bff.routes());`, add
`app.route("/", accountRoutes);`.

### Show the session and a sign-in button

Save this as `account.jsx`. A 401 from `/auth/session` means the visitor
can sign in. A failed request can also leave the client signed out.
Listen for the error event so a service failure offers a retry.

```tsx
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BffClient } from "@udibo/oauth2/client";
import { OAuth2Provider, useOAuth2 } from "@udibo/oauth2/react";

const client = new BffClient();

function Account() {
  const { user, isAuthenticated, isLoading, error, login, logout } = useOAuth2();
  const [unavailable, setUnavailable] = useState(false);
  // A non-401 session error emits an event and returns a signed-out session.
  useEffect(() => client.subscribe((event) => {
    if (event.type === "error") setUnavailable(true);
  }), []);

  if (isLoading) return <p role="status">Checking your session…</p>;
  if (unavailable || error) {
    return <p role="alert">Could not load your session. <a href="/account">Try again</a></p>;
  }
  if (!isAuthenticated) {
    return <button onClick={() => login({ returnTo: "/account" })}>Sign in</button>;
  }
  return (
    <>
      <h1>Hello, {String(user?.name ?? user?.sub ?? "there")}</h1>
      <button onClick={() => logout({ returnTo: "/account" })}>Sign out</button>
    </>
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("Missing root element");
createRoot(root).render(
  <OAuth2Provider client={client}>
    <Account />
  </OAuth2Provider>,
);
```

Build the browser script from the same directory.

```sh
npx esbuild account.jsx --bundle --jsx=automatic --outfile=account.js
```

For TypeScript, save the same component as `account.tsx` and use
`account.tsx` in the build command. Keep the output name `account.js`.
The build compiles JSX. Run your project's type checker separately.

### Check sign-in, reload and sign-out

1. [Start the provider and app](../quickstart.md#run-it) in separate
   terminals. Open <http://127.0.0.1:3100/account> in a fresh browser
   session. Use `127.0.0.1` throughout.
2. Choose **Sign in** and use the quickstart's local test account.
   Expect **Hello, Alice Example** on `/account`. Reload and check that
   the same name appears.
3. Choose **Sign out**. The page should offer **Sign in** again. The
   provider may still remember the user. Signing out here ends the app
   session.

The account page is public. Enforce permissions on the server for
[each protected API request](protect-an-api.md).

## Provide the client once

```tsx
import { BffClient } from "@udibo/oauth2/client";
import { OAuth2Provider, RequireAuth, useOAuth2 } from "@udibo/oauth2/react";

const client = new BffClient();

function Account() {
  const { user, logout } = useOAuth2();
  return (
    <section>
      <p>Signed in as {String(user?.name ?? user?.sub ?? "user")}</p>
      <button onClick={() => logout()}>Sign out</button>
    </section>
  );
}

export function App() {
  return (
    <OAuth2Provider client={client}>
      <RequireAuth fallback={<p>Checking your session…</p>}>
        <Account />
      </RequireAuth>
    </OAuth2Provider>
  );
}
```

`RequireAuth` starts sign-in when the session is unauthenticated. It starts none
while a `logout()` from `useOAuth2()` is signing out, so a sign-out button on a
protected page ends at the logout destination rather than the login page. The
guard covers only that hook: calling `client.logout()` directly bypasses it. If
the logout navigation never completes, for example a `beforeunload` handler
cancels it or the logout URL answers `204` or a download, the page stays on
`fallback` until it is reloaded. Use
`useOAuth2()` directly when a page should stay public and offer an explicit
sign-in button. Construct the client once per browser app, not on every render.
For server rendering, derive any initial auth state from the current request; do
not share a token-owning `DirectClient` across users.

Neither `RequireAuth` nor `useOAuth2().login()` can pass per-call authorize
parameters. When the authorization server needs one on every sign-in, such as
an API `audience` or an RFC 8707 `resource`, set it once on the `DirectClient`:

```ts
import { DirectClient } from "@udibo/oauth2/client";

const client = new DirectClient({
  clientId: "spa",
  issuer: "https://auth.example.com",
  redirectUri: "https://app.example.com/callback",
  authorizationParams: { audience: "https://api.example.com" },
});
```

Every sign-in the client starts sends `authorizationParams`. A call that passes
its own `extraParams` (through `useDirectClient().login(...)`) overrides a
default of the same name. Both refuse the parameters the client owns:
`response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`,
`code_challenge_method`, `scope`, `nonce`, `request` and `request_uri`. Set
`scope` and `redirectUri` through their own options. A parameter name may hold
letters, digits, `_` and `-` only, since a server may read `redirect.uri` or a
padded name as one of those. The same names are dropped from the configured
authorization endpoint's own query string. Behind a `HonoBff`, pin extra
parameters in the BFF's `extraParams` instead.

Every `DirectClient` endpoint, configured or discovered, must be an `https:`
URL, and so must the `issuer` and a `login({ origin })` override. Plain `http:`
is accepted for a loopback host only (`localhost`, `*.localhost`,
`127.0.0.0/8`, `[::1]`). The constructor refuses any other configured URL, and
discovery fails on a document that names one, before the browser is sent
anywhere. For an authorization server on a private development or CI network,
such as `http://idp:9000` in a container, set `allowInsecureEndpoints: true`:
it accepts plain `http:` on any host, so tokens and codes travel unencrypted,
and still refuses every other scheme. Never set it in production.

`<RequireAuth>`, `DirectClient.handleAuthorizationCallback` and `<OAuth2Callback>` pass
`returnTo` through `safeReturnTo`, so a value that is not an in-app path —
`//evil.example/x`, `/\evil.example`, an absolute or `javascript:` URL —
becomes `/` before `<RequireAuth>` starts a sign-in, on the way out of the
callback, and again before `onNavigate` receives it. `DirectClient.login`
stores the value as given, so a `HonoBff` in front applies only its own
`maxReturnToLength` and `defaultReturnTo`.

## Choose the callback route in React

In a React component, `useOAuth2()` gives you a `login` function that
navigates for you. If you call `client.login()` directly, navigate to the
URL it returns with `window.location.assign(url)`. The provider sends
the browser back to your registered callback URL. Use `returnTo` for
the page the user wanted, such as `/reports`.

| Client | Start sign-in | Registered callback |
| --- | --- | --- |
| `BffClient` | Navigate to the backend login route, usually `/auth/login` | Let the backend serve `/auth/callback`. Load the resulting session in React. |
| Browser `DirectClient` | Navigate to the authorization URL returned by `login()` | Mount `OAuth2Callback` under `OAuth2Provider` on the registered route. |

Keep the callback reachable before sign-in completes. A route guard on
that page can start another redirect before the first exchange finishes.
Keep `returnTo` on your application origin.

### Test a React OIDC callback after a redirect

Your app may create a new client when the browser returns. That client
needs the pending sign-in request from the original tab. This test
creates one client to start sign-in and another to handle the callback.
It checks that the sign-in URL starts at the authorization endpoint
from discovery and keeps the same tab's `sessionStorage` between steps.

Use Node.js 24.15+ on the 24.x line or Node.js 26.
Run `npm install @udibo/oauth2 react@19 react-dom@19 jsdom@30`, save
this program as `callback.mts` and run `node callback.mts`. A local test
issuer supplies an authorization response. [React's act helper](https://react.dev/reference/react/act)
flushes the component updates in a simulated document.

```ts
import assert from "node:assert/strict";
import { JSDOM } from "jsdom";
import { act, createElement } from "react";
import {
  DirectClient,
  SessionStorageAuthRequestStorage,
} from "@udibo/oauth2/client";
import { OAuth2Callback, OAuth2Provider, useOAuth2 } from "@udibo/oauth2/react";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const callback = "https://app.example/callback";
const tenant = await createFakeTenant({ issuer });
await tenant.addClient({ id: "spa", redirectUris: [callback] });
await tenant.addUser({ id: "42", username: "ada" });
tenant.signInAs("42");
const dom = new JSDOM('<div id="root"></div>', { url: "https://app.example/reports" });
Object.assign(globalThis, {
  window: dom.window,
  document: dom.window.document,
  IS_REACT_ACT_ENVIRONMENT: true,
});
Object.defineProperty(globalThis, "sessionStorage", {
  value: dom.window.sessionStorage,
  configurable: true,
});

function startApp() {
  return new DirectClient({
    issuer,
    clientId: "spa",
    redirectUri: callback,
    fetch: (input, init) => tenant.fetch(new Request(input, init)),
  });
}

const initial = startApp();
const metadata = await initial.discover();
assert.ok(metadata.authorization_endpoint);
const endpoint = new URL(metadata.authorization_endpoint);
const login = await initial.login({ scope: "openid", returnTo: "/reports" });
const target = new URL(login.url);
assert.equal(target.origin, endpoint.origin);
assert.equal(target.pathname, endpoint.pathname);
assert.equal(target.searchParams.get("scope"), "openid");
assert.equal(target.searchParams.get("redirect_uri"), callback);
const state = target.searchParams.get("state");
assert.ok(state);
const pending = new SessionStorageAuthRequestStorage();
assert.ok(pending.get(state));

const redirect = await tenant.fetch(new Request(target));
const location = redirect.headers.get("Location");
assert.ok(location);

dom.reconfigure({ url: location });
const client = startApp();
const { createRoot } = await import("react-dom/client");
const container = document.getElementById("root")!;
const root = createRoot(container);
const navigation = Promise.withResolvers<string>();

function Page() {
  const { user } = useOAuth2();
  return createElement("main", null,
    createElement(OAuth2Callback, {
      onNavigate: navigation.resolve,
      fallback: (error) => {
        navigation.reject(error);
        return "Sign-in failed";
      },
    }),
    createElement("span", null, typeof user?.sub === "string" ? user.sub : "Loading"),
  );
}

try {
  await act(async () => {
    root.render(createElement(OAuth2Provider, { client, children: createElement(Page) }));
  });
  await act(async () => {
    assert.equal(await navigation.promise, "/reports");
  });
  assert.equal(container.textContent, "42");
  assert.equal(pending.get(state), null);
  console.log("React received the subject and the return path");
} finally {
  await act(async () => root.unmount());
  dom.window.close();
}
```

Expect `React received the subject and the return path`. The component
finds subject `42` through `useOAuth2()`. The navigation hook receives
`/reports`. In the app, have your router replace the callback URL with
that path so the code leaves the address bar.

The test changes the simulated URL and creates a new client. Only the
test needs to expose JSDOM's storage to Node. In a browser, `DirectClient`
uses `sessionStorage` by default for the pending request. The last
assertion checks that the callback consumed the request.

If the callback fails, check the registered redirect and confirm it
returns to the same origin in the same tab. A new in-memory store loses
the pending request on reload. [Test that failure](angular.md#test-a-new-injector-after-the-redirect)
before changing the route guard. If the callback succeeds but the page
stays signed out, check that the callback and the page use the same
provider. With a backend, check the session request after the browser
returns.

## Show or hide by permission

`useAuthorization()` returns the signed-in user's roles, permissions and active
organization as one checkable object. Use it for rendering hints only; the API
enforces.

```tsx
import { useAuthorization } from "@udibo/oauth2/react";

export function PostActions() {
  const authorization = useAuthorization();
  return authorization.can("posts:write") ? <button>Edit</button> : null;
}
```

Behind a `BffClient` the claims come from the BFF session. Behind a
`DirectClient` the provider reads the UserInfo endpoint once per sign-in and
`useAuthorization()` answers from that, because a server may leave `roles`,
`permissions` and `org_roles` out of the ID token. Once UserInfo has answered
it decides those three claims: one it omits is absent, whatever the ID token
says. Until it answers, every check is `false`. The checks fall back to the
ID-token claims only when the server has no UserInfo endpoint, the request
fails, or the answer's `sub` differs from the ID token's. The claims clear on
sign-out, when another user signs in and when the provider is given a
different client, and they are not re-read on a token refresh: a role granted
mid-session shows after the next sign-in or reload. A server that issues no ID
token has its UserInfo endpoint read twice per sign-in, once for `user` and
once for these checks.

With a `HonoBff`, `bff.readSession(c)` gives the server the answer
`GET /auth/session` gives the browser, without tokens. Pass it to the provider
as `initialState`, and a signed-in page renders signed in on the first paint
instead of waiting for the session probe:

```tsx
import type { SessionState } from "@udibo/oauth2/client";
import { BffClient } from "@udibo/oauth2/client";
import { OAuth2Provider } from "@udibo/oauth2/react";
import type { ReactNode } from "react";

const client = new BffClient();

export function Root(
  props: { session: SessionState; children: ReactNode },
) {
  return (
    <OAuth2Provider client={client} initialState={props.session}>
      {props.children}
    </OAuth2Provider>
  );
}
```

`readSession` applies the same session lifetime as the probe. In
`sessionMode:
"own"`, it destroys a session past `sessionMaxAgeMs` and clears
its cookie. Shared mode leaves lifetime enforcement to the application and its
session store. It sets no caching policy, so send a page rendered from its
answer with a private or `no-store` `Cache-Control`.

While signed in, the provider re-checks the session shortly before
`sessionExpiresInSeconds` elapses. A BFF session whose access token has expired reports
`sessionExpiresInSeconds: 0` until a proxied call refreshes the token, so the provider
backs off rather than polling: it checks after 5 seconds, then doubles the wait
after each check that fails or reports no later expiry, up to one check every 5
minutes per tab. A check that reports a later expiry returns it to the
pre-expiry schedule, never more often than every 5 seconds. Each wait is
shortened by a random amount of up to 10% so tabs do not check in step, but
never to under 5 seconds. A `BffClient.fetch` that gets a `401` still signs the UI
out immediately.

A rendering guard does not protect data. Keep bearer/session validation,
required scopes, and record-level authorization on the server. Use the same
`BffClient.fetch` for credentialed API calls so the CSRF header is included.

## Test the first server render

A React server can render the right account on the first response by
passing `OAuth2Provider` the session for that request. Test two renders
in succession. If the second visitor sees the first visitor's name,
check your session source, client lifetime and HTML cache policy.

Install `@udibo/oauth2`, `react` and `react-dom`. Save this example as
`render.mts` and run `node render.mts` with Node.js 22.18 or later.
It uses React's [static markup renderer](https://react.dev/reference/react-dom/server/renderToStaticMarkup)
to inspect the HTML before client effects run.

```ts
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { BffClient, type SessionState } from "@udibo/oauth2/client";
import { OAuth2Provider, useOAuth2 } from "@udibo/oauth2/react";

function Account() {
  const { isAuthenticated, user } = useOAuth2();
  const name = user?.name;
  const label = typeof name === "string" ? name : "Account";
  return createElement("span", null, isAuthenticated ? label : "Sign in");
}

function render(session: SessionState) {
  return renderToStaticMarkup(
    createElement(OAuth2Provider, {
      client: new BffClient(),
      initialState: session,
      children: createElement(Account),
    }),
  );
}

const signedOut: SessionState = {
  isAuthenticated: false,
  user: null,
  sessionExpiresInSeconds: null,
  logoutUrl: null,
};
const signedIn: SessionState = {
  ...signedOut,
  isAuthenticated: true,
  user: { sub: "42", name: "Avery" },
};
console.log(render(signedIn));
console.log(render(signedOut));
```

Expect `<span>Avery</span>` and then `<span>Sign in</span>`. This
checks only what the server renders. Static markup cannot hydrate.
For an interactive app, let the framework render and hydrate the page.
Read each visitor's session from the incoming request and pass only the
browser-safe session fields that the UI needs. Keep access tokens and
refresh tokens in the BFF.

The [React Router template](../../templates/react-router/README.md#check-a-protected-loader)
reads the session before a loader can return a protected page.
In Next.js, a [Server Component reads the session](nextjs.md#run-the-full-app-in-a-browser)
from the same BFF.
Send personalized HTML with `Cache-Control: private, no-store`.

## Forms for an app that hosts its own login

Applications using Udibo redirect to hosted sign-in. Use the optional components
below only on login pages your own application hosts. They provide fields and
submission state; they do not create routes, sessions, or an identity service.

| Component                                       | Use                                       |
| ----------------------------------------------- | ----------------------------------------- |
| `SignInForm`, `SignUpForm`                      | App-owned password login and registration |
| `RequestPasswordResetForm`, `ResetPasswordForm` | Request and complete a password reset     |
| `MfaEnrollmentForm`, `MfaChallengeForm`         | Display enrollment and challenge controls |
| `UserMenu`                                      | User display and sign-out action          |

```tsx
import { SignInForm } from "@udibo/oauth2/react/components";

export function SignInPage() {
  return (
    <SignInForm
      action="/auth/signin"
      onSubmit={async (values) => {
        const response = await fetch("/auth/signin", {
          method: "POST",
          headers: { "content-type": "application/json", "x-csrf": "1" },
          body: JSON.stringify(values),
        });
        if (!response.ok) {
          return {
            error: "Sign-in failed. Check your credentials.",
          };
        }
      }}
      onSuccess={() => location.assign("/")}
    />
  );
}
```

This assumes your application has mounted that sign-in endpoint. Validate the
request and create a session in the backend's authentication hook. If MFA is
enabled, route first-factor success to the challenge instead of immediately
navigating to an authenticated page; see [MFA](add-mfa.md).

`onSubmit` returns nothing for success or `{ error, fieldErrors }` for a form
failure. `onSuccess` is a UI side effect, not an authorization gate; errors in
that callback are isolated.

Every form renders `method="post"` unless you pass `method`, with or without an
`action`. A submit before React hydrates, or after the bundle fails to load, is
a native browser submit, and posting keeps passwords and codes out of the URL,
browser history and access logs. Without an `action` it posts back to the
current page, so that route must accept a `POST` or the person sees an error;
set `action` to the backend route that handles a no-JavaScript submit and
return the appropriate redirect from it. Do not pass `method="get"` to these
forms: it puts their fields in the URL.

A route that handles that native submit receives a form-encoded `POST`, which
any other site can also send with the person's cookies. Point `action` at the
`honoIdentityRoutes` route, which checks the request is same-origin, or check
`Origin` or `Sec-Fetch-Site` in your own handler.

## Account settings components

Four components cover the signed-in half of an account page: where the account
is signed in, which social accounts are linked, its API keys, and its password. Each takes
its data as props and reports each action through a callback or `onSubmit`.
They do not load data, call your server, or add routes. Load the data in your
route and pass it in, then pass the updated data once an action succeeds.
Applications that use Udibo's hosted sign-in already have this page there; use
these where your application runs its own account backend.

| Component            | Use                                                                    |
| -------------------- | ---------------------------------------------------------------------- |
| `SessionList`        | Signed-in sessions, with sign-out for one session or every other one    |
| `LinkedAccounts`     | Linked social accounts, with disconnect and connect                    |
| `ApiKeys`            | API keys, with create (the new key shown once) and revoke              |
| `ChangePasswordForm` | Change a password, or set a first one on an account that has none      |

```tsx
import {
  ChangePasswordForm,
  type LinkedAccount,
  LinkedAccounts,
  SessionList,
  type SessionListItem,
} from "@udibo/oauth2/react/components";

async function send(path: string, init: RequestInit) {
  const response = await fetch(path, {
    ...init,
    headers: { "content-type": "application/json", "x-csrf": "1" },
  });
  if (!response.ok) return { error: "That didn't work. Try again." };
}

export function SecurityPage(props: {
  sessions: SessionListItem[];
  accounts: LinkedAccount[];
  hasPassword: boolean;
  reload: () => void;
}) {
  return (
    <>
      <h2>Sessions</h2>
      <SessionList
        sessions={props.sessions}
        onRevoke={async (session) => {
          const failed = await send(`/account/sessions/${session.id}`, {
            method: "DELETE",
          });
          if (failed) return failed;
          props.reload();
        }}
        onRevokeOthers={async () => {
          const failed = await send("/account/sessions", { method: "DELETE" });
          if (failed) return failed;
          props.reload();
        }}
      />

      <h2>Connected accounts</h2>
      <LinkedAccounts
        accounts={props.accounts.map((account) => ({
          ...account,
          canUnlink: props.hasPassword || props.accounts.length > 1,
        }))}
        onUnlink={async (account) => {
          const failed = await send(`/account/identities/${account.id}`, {
            method: "DELETE",
          });
          if (failed) return failed;
          props.reload();
        }}
      />

      <h2>Password</h2>
      <ChangePasswordForm
        hasPassword={props.hasPassword}
        minLength={12}
        onSubmit={(values) =>
          send("/account/password", {
            method: "POST",
            body: JSON.stringify(values),
          })
        }
        onSuccess={props.reload}
      />
    </>
  );
}
```

The components only offer actions; your server decides them. Check on the
server that the session or linked account belongs to the signed-in person, and
refuse an unlink that would leave no way to sign in. `canUnlink: false` only
hides that account's Disconnect button.

`SessionList` never offers to sign out the session marked `current`. Summarize
each session's user agent into `device` on your server. Leave out `onRevoke` and
`onRevokeOthers`, or `onUnlink`, for a read-only list.

Give each session and linked account an opaque, non-secret `id`, such as a
public row id. Never use the session token or cookie value: the id is not shown
as text, but it is written into the page's attributes and hidden inputs.

`ChangePasswordForm` sends `revokeOtherSessions: true` by default and says that
other sessions will be signed out. Pass `revokeOtherSessions="optional"` to give
the person a checkbox, or `false` to keep other sessions. Your server signs the
sessions out. With `hasPassword={false}` the form drops the current-password
field to set a first password. Without a current password, check on the server
that the request comes from the account owner, for example with a recent
sign-in, a passkey, or a code. Decide between setting and changing from the
account your server has stored, not from the request: refuse a request without
the current password for an account that already has one.

Dates use the runtime's locale and time zone by default. On a server-rendered
page, pass `formatDate` with a fixed locale and `timeZone` so the server and
browser render the same text.

With `action` set, the components post a form when JavaScript has not loaded.
Their forms always use `post`, so passwords and ids never reach a URL:

- Sign out posts `intent=revoke-session` and `sessionId`.
- Sign out everywhere else posts `intent=revoke-other-sessions`.
- Disconnect posts `intent=unlink-identity` and `identityId`.
- `ChangePasswordForm` posts `currentPassword` (when it has the field),
  `newPassword`, `confirmPassword`, and `revokeOtherSessions` as `"true"` or
  `"false"`. With `revokeOtherSessions="optional"`, an unchecked box posts no
  `revokeOtherSessions`.

A native post cannot carry a CSRF header such as `x-csrf`, so the route that
receives it checks the `Origin` or `Sec-Fetch-Site` header instead.

### API keys

`ApiKeys` lists a person's or organization's keys and creates and revokes them.
Pass the keys your loader read as `apiKeys`, and the permissions the person may
put on a key as `permissions`. Offer only permissions the person holds; your
server refuses the rest. `onCreate` receives `{ name, permissions,
expiresInDays }` and resolves to `{ key }`, the whole key your server returned.
The component shows that key once, in a panel that takes focus, until the
person chooses Done. It never stores the key, and your loader never receives it
again, so pass the updated `apiKeys` without it.

```tsx
import { type ApiKeyItem, ApiKeys } from "@udibo/oauth2/react/components";

export function ApiKeysPage(props: {
  apiKeys: ApiKeyItem[];
  reload: () => void;
}) {
  return (
    <ApiKeys
      apiKeys={props.apiKeys}
      permissions={[{ key: "reports:read", label: "Read reports" }]}
      onCreate={async (input) => {
        const response = await fetch("/account/api-keys", {
          method: "POST",
          headers: { "content-type": "application/json", "x-csrf": "1" },
          body: JSON.stringify(input),
        });
        if (!response.ok) return { error: "Couldn't create the key." };
        const { key } = (await response.json()) as { key: string };
        props.reload();
        return { key };
      }}
      onRevoke={async (apiKey) => {
        const response = await fetch(`/account/api-keys/${apiKey.id}`, {
          method: "DELETE",
          headers: { "x-csrf": "1" },
        });
        if (!response.ok) return { error: "Couldn't revoke that key." };
        props.reload();
      }}
    />
  );
}
```

With Udibo, your server forwards these calls with the person's access token to
`/api/account/api-keys` on your tenant's host, or to
`/api/organizations/{organizationId}/api-keys` for an organization's keys.
Creating or revoking a key needs a sign-in from the last five minutes. When
Udibo answers `403` with `reason: "step_up_required"`, send the person through
sign-in again with `prompt=login`, then retry.

With `action` set, Revoke posts `intent=revoke-api-key` and `keyId`, and the
create form posts `intent=create-api-key`, `name`, one `permissions` value per
checked box, and `expiresInDays`. After handling a native create, render the
page with the new key as `createdKey`, once.

## Styling and custom markup

Components are unstyled. Use `className`, the per-slot `classNames` map, or
stable `data-oauth2-*` attributes. `AuthFormClassNamesProvider` supplies shared
form classes, including `ChangePasswordForm`'s; an individual form can override
a slot. `UserMenu`, `SessionList` and `LinkedAccounts` have their own styling
props.

While a submit is in flight, the submit button shows its pending label and
carries `aria-disabled="true"` instead of `disabled`, so it keeps keyboard
focus; repeat clicks, Enter, and Space are ignored until the submit settles.
Style the pending state with `[data-oauth2-submit][aria-disabled="true"]`, not
`:disabled`. Custom markup built on `useAuthForm` gets the same guard from
`handleSubmit`; mark its button with
`aria-disabled={form.isSubmitting || undefined}`.

For full markup control, use `useAuthForm` or a component's render-prop
children. Your own `<form>` does not get the `method="post"` default: set it,
or a submit before hydration puts the fields in the URL. Keep labels, error associations, focus behavior, and autocomplete
attributes when replacing markup. The
[component API](https://jsr.io/@udibo/oauth2/doc/react/components) lists the
slots and props.

See the [React Router template](../../templates/react-router/README.md) for a
complete app, and [testing](testing.md) for mock providers and BFF session
fixtures.
