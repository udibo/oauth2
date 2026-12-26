# Run an OAuth2 authorization server in Express

For an Express app signing users in through an OpenID provider, see
[Add sign-in to Express](add-sign-in.md).

Mount the token handler before `express.urlencoded()`. OAuth clients send
a form body, and the handler needs the original request stream to validate
its parameters. Your other routes can still use [Express body parsing](https://expressjs.com/en/5x/api/express/#expressurlencoded).

## Test the Express token endpoint

Use Node.js 22.18 or later. Install Express and the OAuth2 package.

```sh
npm install express@5 @udibo/oauth2
```

For JavaScript, save this as `check.mjs` and run `node check.mjs`.
For TypeScript, save the same program as `check.mts` and run `node check.mts`.
The listener uses a free loopback port. A temporary worker requests an
access token, then the same server checks an ordinary form through the
Express parser.

```js
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import express from "express";
import { ExpressAuthorizationServer } from "@udibo/oauth2/express/authorization-server";
import { ClientCredentialsGrant } from "@udibo/oauth2/server/authorization";
import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const secret = randomUUID();
const { services } = await createMemoryAuthorizationServer({
  clients: [{ client: { id: "reports", grants: ["client_credentials"] }, secret }],
});
const app = express();
const listener = app.listen(0, "127.0.0.1");
try {
  await once(listener, "listening");
  const address = listener.address();
  assert(address && typeof address === "object");
  const issuer = "http://127.0.0.1:" + address.port;
  const tokenEndpoint = issuer + "/oauth2/token";
  const server = new ExpressAuthorizationServer({
    issuer,
    tokenEndpoint,
    services,
    grants: { clientCredentials: new ClientCredentialsGrant() },
  });

  app.post("/oauth2/token", server.tokenHandler());
  app.use(express.urlencoded({ extended: false }));
  app.post("/search", (req, res) => {
    res.sendStatus(req.body.query === "invoices" ? 200 : 400);
  });

  const basic = Buffer.from("reports:" + secret).toString("base64");
  const token = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { Authorization: "Basic " + basic },
    body: new URLSearchParams({ grant_type: "client_credentials" }),
  });
  assert.equal(token.status, 200);
  assert.equal((await token.json()).token_type, "Bearer");
  const form = await fetch(issuer + "/search", {
    method: "POST",
    body: new URLSearchParams({ query: "invoices" }),
  });
  assert.equal(form.status, 200);
  await form.body?.cancel();
  console.log(token.status, form.status);
} finally {
  listener.close();
}
```

The check prints `200 200`. Only the token endpoint reads a form directly.
The second request proves that the rest of the app still gets a parsed body.

## Diagnose a failed exchange

- **404**. Check that the incoming method is POST and that a router prefix
  has not moved `/oauth2/token`. Advertise the exact public URL.
- **Missing form fields**. Check the order of middleware on both the app
  and its parent router. Global body parsing can consume the stream before
  the OAuth handler runs.
- **`invalid_client`**. Check the registered client ID, authentication
  method and secret. Keep the secret on the server and out of logs.

## Add browser sign-in

A machine token has no signed-in user. To issue tokens after a person signs
in, [configure authorization code and consent](host-an-authorization-server.md)
and register a redirect URI for that client. For a full application with
login and consent, see the [Hono example](../../examples/hono/app-with-own-auth/README.md).

If Express is the client, [test a Passport.js callback](passport.md)
with a session and a PKCE challenge.

Use HTTPS and a trusted issuer setting outside this local check. Replace
the fixture with persistent stores and [test those stores](testing.md)
before serving traffic.
