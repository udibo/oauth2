# Test a Passport.js OAuth2 callback with PKCE in Express

If Passport rejects a callback before your API sees a request, check
whether the browser returned both the session cookie and the original
`state` value. The [OAuth2 strategy](https://www.passportjs.org/packages/passport-oauth2/)
keeps its pending state and PKCE verifier in the Express session when
you enable `state: true` and `pkce: true`.

## Run a complete authorization code exchange

This Node.js test makes two requests for permission to read reports.
The first callback omits state. The second starts a fresh authorization,
keeps state and reaches the API's scope check.

Use Node.js 22.18 or later. Install the packages, save the example as
`grant.mts` and run `node grant.mts`.

```sh
npm install @udibo/oauth2 express@5 express-session@1 passport@0.7 passport-oauth2@1.8 supertest@7
```

Supertest acts as a browser and keeps its cookies. The test issuer approves
a seeded user in memory. The token endpoint and client routes share one
temporary loopback listener.

```ts
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import express from "express";
import session from "express-session";
import passport from "passport";
import OAuth2Strategy from "passport-oauth2";
import request from "supertest";
import { ExpressAuthorizationServer } from "@udibo/oauth2/express/authorization-server";
import { Scope } from "@udibo/oauth2/server";
import { AuthorizationCodeGrant } from "@udibo/oauth2/server/authorization";
import { ResourceServer } from "@udibo/oauth2/server/resource";
import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const clientSecret = randomUUID();
const app = express();
const listener = app.listen(0, "127.0.0.1");
try {
  await once(listener, "listening");
  const address = listener.address();
  assert(address && typeof address === "object");
  const issuer = "http://127.0.0.1:" + address.port;
  const tokenURL = issuer + "/oauth2/token";
  const callbackURL = issuer + "/callback";
  const client = {
    id: "web",
    grants: ["authorization_code"],
    redirectUris: [callbackURL],
  };
  const fixture = await createMemoryAuthorizationServer({
    issuer,
    clients: [{ client, secret: clientSecret }],
    users: [{ user: { id: "42", username: "ada" }, password: randomUUID() }],
    scopesSupported: ["reports:read"],
  });
  const { services } = fixture;
  const server = new ExpressAuthorizationServer({
    issuer,
    tokenEndpoint: tokenURL,
    services,
    grants: { authorizationCode: new AuthorizationCodeGrant() },
  });
  app.post("/oauth2/token", server.tokenHandler());
  const api = new ResourceServer({ services: { tokenService: services.tokenService } });

  app.use(session({
    secret: randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
  }));
  app.use(passport.initialize());
  passport.use(new OAuth2Strategy({
    authorizationURL: issuer + "/oauth2/authorize",
    tokenURL,
    clientID: client.id,
    clientSecret,
    callbackURL,
    scope: ["reports:read"],
    state: true,
    pkce: true,
  }, (
    token: string,
    _refresh: string,
    _profile: unknown,
    done: OAuth2Strategy.VerifyCallback,
  ) => {
    const report = new Request("https://api.example/reports", {
      headers: { Authorization: "Bearer " + token },
    });
    api.authenticate(report, new Scope("reports:read")).then(
      (context) => done(null, { caller: context.client.id }),
      (error) => done(error),
    );
  }));
  const authorize = passport.authenticate("oauth2", { session: false });
  app.get("/connect", authorize);
  app.get("/callback", authorize, (req, res) => res.json(req.user));

  const browser = request.agent(listener);
  for (const keepState of [false, true]) {
    const start = await browser.get("/connect").expect(302);
    const url = new URL(start.headers.location);
    assert.equal(url.origin + url.pathname, issuer + "/oauth2/authorize");
    assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    assert.equal(url.searchParams.get("code_challenge")?.length, 43);
    assert.equal(url.searchParams.has("code_verifier"), false);
    assert.ok(url.searchParams.get("state"));
    const redirect = await fixture.authorize(url.href);
    const location = redirect.headers.get("location");
    assert.ok(location);
    const callback = new URL(location);
    assert.equal(callback.origin + callback.pathname, callbackURL);
    assert.ok(callback.searchParams.get("code"));
    if (!keepState) callback.searchParams.delete("state");
    const result = await browser.get(callback.pathname + callback.search);
    assert.equal(result.status, keepState ? 200 : 403);
    if (keepState) assert.deepEqual(result.body, { caller: "web" });
  }
  console.log("Missing state refused, reports grant accepted");
} finally {
  listener.close();
}
```

Expect `Missing state refused, reports grant accepted`. The first
callback gets 403. Passport uses the second code and the saved verifier
at the token endpoint. The issuer [checks the verifier against the
challenge](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.6).
The API then verifies the resulting token and requires `reports:read`.
The response identifies the authorized client as `web`.

## Decide what belongs in the session

`session: false` tells Passport to skip creating a persistent login for the
result of this exchange. The OAuth2 strategy still needs the pending request
in the Express session. Register that middleware before the client routes.
For multiple app instances, configure a shared store and a stable secret.
The [Express session middleware](https://expressjs.com/en/resources/middleware/session/)
defaults to an in-memory store for development.

Register the exact HTTPS callback URL in production. Use secure, HTTP-only
cookies and a SameSite policy that lets the browser return the session on
your callback. For this top-level GET redirect, `SameSite=Lax` works.
Keep the client secret and tokens on the server. When hosting your own
issuer, mount the [Express token handler before a form parser](express.md).

Here `req.user` holds only the API's result for this request. An OAuth2
access grant alone does not establish the identity of a person. For OpenID
Connect sign-in, [test the ID token exchange](use-udibo.md#test-server-side-pkce-in-typescript).
