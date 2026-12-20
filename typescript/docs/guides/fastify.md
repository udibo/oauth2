# Validate JWT access tokens in Fastify

A Fastify API can verify JWT access tokens against an issuer's public
keys with `JwksTokenReader`. Set the expected issuer and audience on the
reader. Then check the scope for the particular route with
`ResourceServer.authenticate()`. A signed token for another API must fail
even if it carries the right scope.

## Test a protected GET route

Use Node.js 22.18 or later and Fastify 5.

```sh
npm install fastify@5 @udibo/oauth2
```

For JavaScript, save this as `check.mjs` and run `node check.mjs`.
For TypeScript, save the same program as `check.mts` and run `node check.mts`.

A local test tenant signs three access tokens. It answers discovery and
key requests in memory.
[Fastify injection](https://fastify.dev/docs/latest/Guides/Testing/) exercises
the route without opening a port.

```js
import assert from "node:assert/strict";
import Fastify from "fastify";
import { Scope } from "@udibo/oauth2/server";
import { JwksTokenReader, ResourceServer } from "@udibo/oauth2/server/resource";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const audience = "https://reports.example";
const tenant = await createFakeTenant({ issuer });
await tenant.addUser({ id: "42", username: "ada" });
await tenant.addClient({ id: "web", accessTokenFormat: "jwt", audience });
await tenant.addClient({
  id: "other",
  accessTokenFormat: "jwt",
  audience: "https://billing.example",
});

const tokenService = new JwksTokenReader({
  issuer,
  audience,
  fetch: (input, init) => tenant.fetch(new Request(input, init)),
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) => (claims.sub ? { id: claims.sub } : undefined),
});
const server = new ResourceServer({ services: { tokenService } });
const app = Fastify();
app.get("/reports", async (request, reply) => {
  const headers = new Headers();
  if (request.headers.authorization) {
    headers.set("Authorization", request.headers.authorization);
  }
  const input = new Request(audience + "/reports", { headers });
  try {
    const scope = new Scope("reports:read");
    const { client } = await server.authenticate(input, scope);
    return { clientId: client.id };
  } catch (error) {
    return reply.send(server.handleAuthError(error));
  }
});

try {
  const checks = [
    { clientId: "other", scope: "reports:read", status: 401, error: /invalid_token/ },
    { clientId: "web", scope: "reports:export", status: 403, error: /insufficient_scope/ },
    { clientId: "web", scope: "reports:read", status: 200 },
  ];
  const results = [];
  for (const { clientId, scope, status, error } of checks) {
    const token = await tenant.issueAccessToken({ clientId, userId: "42", scope });
    const response = await app.inject({
      url: "/reports",
      headers: { authorization: "Bearer " + token },
    });
    assert.equal(response.statusCode, status);
    if (error) {
      assert.match(String(response.headers["www-authenticate"]), error);
    } else {
      assert.equal(response.json().clientId, "web");
    }
    results.push(response.statusCode);
  }
  console.log(...results);
} finally {
  await app.close();
}
```

## Read the results

The program prints `401 403 200`. All three tokens come from the same
issuer. The audience and the granted scope determine the outcome.

| Token | Result | What to check |
| --- | --- | --- |
| Billing API audience, read scope | 401 `invalid_token` | Request a token for the reports API. |
| Reports API audience, export scope | 403 `insufficient_scope` | Request a grant that includes `reports:read`. |
| Reports API audience, read scope | 200 | The route identifies the calling client as `web`. |

The error path passes the complete Web `Response` to
[Fastify's reply](https://fastify.dev/docs/latest/Reference/Reply/).
That preserves both the status and the `WWW-Authenticate` challenge so
the client can distinguish an invalid token from a missing permission.

## Connect a real issuer

Keep one reader per trusted issuer configuration so requests share its key
cache. Set your API identifier as the audience, remove the test `fetch`
override and let the reader discover the public keys over HTTPS. If your
app also [hosts an authorization server](host-an-authorization-server.md),
configure its JWT access token audience to match.

This route accepts bearer tokens in the authorization header on a fixed
GET path. For other request methods or sender-constrained tokens, preserve
the original method, public URL and relevant headers when constructing the
Web request. See [DPoP validation](protect-an-api.md#accept-dpop-bound-tokens)
and [JWT type, audience and key checks](protect-an-api.md#strategy-2-local-jwt-validation-against-the-jwks-endpoint).
