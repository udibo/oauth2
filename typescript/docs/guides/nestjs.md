# Run an OAuth2 server in NestJS

Use the NestJS Express platform to mount the OAuth2 routes before
`app.listen()`. Clients can then discover the issuer, read its public
signing keys and request a machine token. A
[global prefix](https://docs.nestjs.com/faq/global-prefix) such as `api`
applies to controller routes. It leaves this
[global middleware](https://docs.nestjs.com/middleware) at the root.

## Test discovery, keys and the token endpoint

Use Node.js 22.18 or later and NestJS 11. The example uses the default
Express adapter and an empty dynamic module so it runs without a decorator
compiler.

```sh
npm install @udibo/oauth2 @nestjs/common@11 @nestjs/core@11 @nestjs/platform-express@11 reflect-metadata rxjs
```

For JavaScript, save this as `check.mjs` and run `node check.mjs`.
For TypeScript, save the same program as `check.mts` and run `node check.mts`.

The program sends requests only to a temporary loopback listener.
The static issuer `https://login.example` represents the public origin a reverse proxy would
expose. The assertions check what a client would learn from the discovery
document.

```js
import "reflect-metadata";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { NestFactory } from "@nestjs/core";
import { ExpressAuthorizationServer } from "@udibo/oauth2/express/authorization-server";
import {
  AuthorizationCodeGrant,
  ClientCredentialsGrant,
  generateSigningKey,
  StaticSigningKeyProvider,
} from "@udibo/oauth2/server/authorization";
import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const secret = randomUUID();
const { services } = await createMemoryAuthorizationServer({
  clients: [{ client: { id: "reports", grants: ["client_credentials"] }, secret }],
});
const server = new ExpressAuthorizationServer({
  issuer,
  services,
  grants: {
    authorizationCode: new AuthorizationCodeGrant(),
    clientCredentials: new ClientCredentialsGrant(),
  },
  scopesSupported: ["openid"],
  signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
});

const app = await NestFactory.create(
  { module: class AppModule {} },
  { logger: false },
);
try {
  app.setGlobalPrefix("api");
  app.use(server.routes({ authenticateUser: async () => null }));
  await app.listen(0, "127.0.0.1");
  const local = await app.getUrl();
  const prefixed = await fetch(local + "/api/.well-known/openid-configuration");
  assert.equal(prefixed.status, 404);
  await prefixed.body?.cancel();
  const discovery = await fetch(local + "/.well-known/openid-configuration");
  assert.equal(discovery.status, 200);
  const metadata = await discovery.json();
  assert.equal(metadata.issuer, issuer);
  assert.equal(metadata.token_endpoint, issuer + "/token");
  assert.equal(metadata.jwks_uri, issuer + "/jwks");
  const keys = await fetch(local + "/jwks");
  assert.equal(keys.status, 200);
  const published = (await keys.json()).keys;
  assert.equal(published.length, 1);
  assert.equal(published[0].alg, "ES256");
  assert.equal("d" in published[0], false);

  const basic = Buffer.from("reports:" + secret).toString("base64");
  const token = await fetch(local + "/token", {
    method: "POST",
    headers: { Authorization: "Basic " + basic },
    body: new URLSearchParams({ grant_type: "client_credentials" }),
  });
  assert.equal(token.status, 200);
  assert.equal((await token.json()).token_type, "Bearer");
  console.log(prefixed.status, discovery.status, keys.status, token.status);
} finally {
  await app.close();
}
```

The program prints `404 200 200 200`. Nest has no provider at
`/api/.well-known/openid-configuration`. The root discovery URL answers,
`/jwks` returns a public ES256 key and `/token` issues a bearer token for
the reporting service.

## Verify a JWT before a NestJS controller runs

A NestJS API can validate a JWT access token from another issuer.
With the default Express adapter, mount `ExpressResourceServer.protect`
at the public controller path, including the global prefix. For
`@Controller("reports")` and `app.setGlobalPrefix("api")`, that path is
`/api/reports`. A middleware mount at `/reports` would miss the request.

Use the dependencies above. For JavaScript, save this separate program as
`reports.mjs` and run `node reports.mjs`. For TypeScript, save it as
`reports.mts` and run `node reports.mts`. The program calls the
[NestJS decorators](https://docs.nestjs.com/controllers) as functions
so Node.js can run it without a decorator compiler. The API listens
on loopback. A test issuer supplies JWTs and public keys in memory.

```js
import "reflect-metadata";
import assert from "node:assert/strict";
import { Controller, Get } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { ExpressResourceServer } from "@udibo/oauth2/express/resource-server";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const audience = "https://reports.example";
const tenant = await createFakeTenant({ issuer });
await tenant.addUser({ id: "42", username: "ada" });
await tenant.addClient({ id: "web", accessTokenFormat: "jwt", audience });
const tokenService = new JwksTokenReader({
  issuer,
  audience,
  fetch: (input, init) => tenant.fetch(new Request(input, init)),
  getClient: (claims) => ({ id: String(claims.client_id) }),
});
const server = new ExpressResourceServer({ services: { tokenService } });

let reads = 0;
class Reports {
  list() {
    reads++;
    return { reports: [] };
  }
}
Controller("reports")(Reports);
const list = Object.getOwnPropertyDescriptor(Reports.prototype, "list");
assert(list);
Get()(Reports.prototype, "list", list);

const app = await NestFactory.create(
  { module: class AppModule {}, controllers: [Reports] },
  { logger: false },
);
try {
  app.setGlobalPrefix("api");
  app.use("/api/reports", server.protect("reports:read"));
  await app.listen(0, "127.0.0.1");
  const origin = await app.getUrl();
  const route = origin + "/api/reports";
  const missing = await fetch(route);
  assert.equal(missing.status, 401);
  await missing.body?.cancel();
  const caller = { clientId: "web", userId: "42" };
  const billing = await tenant.issueAccessToken({ ...caller, scope: "billing:read" });
  const denied = await fetch(route, { headers: { Authorization: "Bearer " + billing } });
  assert.equal(denied.status, 403);
  assert.match(denied.headers.get("www-authenticate") ?? "", /insufficient_scope/);
  await denied.body?.cancel();
  assert.equal(reads, 0);
  const reports = await tenant.issueAccessToken({ ...caller, scope: "reports:read" });
  const allowed = await fetch(route, { headers: { Authorization: "Bearer " + reports } });
  assert.equal(allowed.status, 200);
  assert.deepEqual(await allowed.json(), { reports: [] });
  assert.equal(reads, 1);
  console.log(missing.status, denied.status, allowed.status, reads);
} finally {
  await app.close();
}
```

Expect `401 403 200 1`. The request without a token gets 401. A valid
token containing only `billing:read` gets 403 with an
`insufficient_scope` challenge. Only the token containing `reports:read`
reaches the controller, so its counter ends at one.

Configure an issuer you trust and the audience registered for your API.
Remove the test `fetch` to load public keys over HTTPS. Keep this
unauthenticated request in your integration tests when changing the
prefix, the controller route or the middleware mount. Also
[test a token for another API](fastify.md#test-a-protected-get-route).

## Diagnose failures in your application

- **Discovery returns 404 at the root.** Check the middleware mount and
  `signingKeys`. The provider serves OpenID Connect discovery and JWKS only
  with signing keys configured.
- **The token request loses form fields.** Register the OAuth2 middleware
  before `app.init()` or `app.listen()` installs the default parsers. If
  your application registers its own parser, check its
  [position relative to the token handler](express.md).
- **Discovery advertises a private host.** Configure the issuer with the
  public HTTPS origin. Match each advertised URL to the route your proxy
  exposes. A Nest controller prefix alone cannot move these endpoints.

## Add interactive sign-in

The machine request authenticates the client. It establishes no user
session. Here `authenticateUser` always returns `null`, so a browser cannot
sign in. For an OpenID Connect provider, register the browser client's
redirect URI, connect authentication and consent to your own session, and
configure [ID token claims and persistent signing keys](host-an-authorization-server.md#turning-on-oidc-issuance).
Replace the in-memory services with
[tested persistent stores](testing.md) before accepting real users.
