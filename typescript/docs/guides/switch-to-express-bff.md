# Switch an Express sign-in route to ExpressBff

Two Express 5 apps used the [local identity provider](run-a-local-identity-provider.md).
Both used authorization code flow with the same client and callback. Each
protected `/account` and had a sign-out link. These are the route changes for
those apps. Keep the old session middleware if other pages still use it.

## Before the switch

The [Passport](passport.md) app used passport 0.7, passport-oauth2 1.8 and
express-session 1.19. Its strategy fetched UserInfo with the access token.
It serialized the returned profile into the session.

```diff
- app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
- app.use(passport.initialize(), passport.session());
- app.get("/login", passport.authenticate("oauth2", { scope: ["openid", "profile"] }));
- app.get("/auth/callback", passport.authenticate("oauth2", { successRedirect: "/account" }));
- app.get("/account", (req, res) => req.isAuthenticated() ? res.send('<a href="/logout">Sign out</a>') : res.redirect("/login"));
- app.get("/logout", (req, res, next) => req.logout(err => err ? next(err) : res.redirect("/")));
```

The express-openid-connect 3.4.1 app used a default import in Node ESM
(`import oidc from "express-openid-connect"`) and took `auth` and
`requiresAuth` from it.

```diff
- app.use(auth({
-   authRequired: false, secret: process.env.SESSION_SECRET,
-   baseURL: "http://127.0.0.1:3100", issuerBaseURL: "http://127.0.0.1:9000",
-   clientID: "web-app", clientSecret: "dev-secret", idTokenSigningAlg: "ES256",
-   authorizationParams: { response_type: "code", scope: "openid profile" },
-   routes: { callback: "/auth/callback" },
- }));
- app.get("/account", requiresAuth(), (_req, res) => res.send('<a href="/logout">Sign out</a>'));
```

## After either switch

Keep the registered callback and give its route to one handler. The example
uses a test secret and HTTP on loopback only. Save it as `after.mjs` and
run `node after.mjs` with the same provider and user as before.

```js
import express from "express";
import { DirectClient } from "@udibo/oauth2/client";
import {
  ExpressBff, MemoryAuthRequestStorageFactory, MemorySessionStore,
} from "@udibo/oauth2/express/bff";

const app = express();
const bff = new ExpressBff({
  client: new DirectClient({
    issuer: "http://127.0.0.1:9000",
    clientId: "web-app",
    clientSecret: "dev-secret",
    redirectUri: "http://127.0.0.1:3100/auth/callback",
    idTokenAlgorithms: ["ES256"],
  }),
  scope: "openid profile",
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
  sessionStore: new MemorySessionStore(),
  cookie: { secure: false },
});
app.use("/auth", bff.routes());
app.get("/", (_req, res) => res.send('<a href="/auth/login?return_to=/account">Sign in</a>'));
app.get("/account", bff.requireSession(), (_req, res) => {
  res.send('<a href="/auth/logout?return_to=/">Sign out</a>');
});
app.listen(3100, "127.0.0.1");
```

| Before | After |
| --- | --- |
| Passport `authorizationURL` and `tokenURL`, or `issuerBaseURL` | `issuer` for discovery from this OIDC provider |
| `clientID`, `clientSecret`, `callbackURL` or `baseURL` plus `routes.callback` | `clientId`, `clientSecret`, absolute `redirectUri` |
| `idTokenSigningAlg`, `authorizationParams.scope` or Passport scope array | Client `idTokenAlgorithms` array and BFF `scope` string |
| Passport `state: true, pkce: true` and session middleware | BFF pending sign-ins use `authRequestStorage`. Signed-in sessions use `sessionStore`. |
| `req.isAuthenticated()` redirect or `requiresAuth()` | `bff.requireSession()` on the protected page |
| `successRedirect` and `/logout` | `return_to` on login and `/auth/logout` |

There is no direct replacement here for arbitrary express-session data,
Passport's serialize/deserialize hooks or the custom UserInfo fetch.
The example only checks sign-in. It does not migrate application profiles.
For deployment, use HTTPS, take secrets from the environment and
[choose durable storage](add-sign-in.md#choose-storage-and-hooks).

## What happened to signed-in browsers

With both sample apps, a browser that was already signed in started a new
login on its first visit to `/account` after the switch. The replacement ran
on the same port and Chromium retained the old cookies. The local provider
still had a session and returned a code without asking for a password. The
callback created a new app session and returned to `/account`. A fresh
browser showed the password form. The sign-out link returned the browser
to the home page.
