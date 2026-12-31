# @udibo/oauth2

[![npm version](https://img.shields.io/npm/v/@udibo/oauth2)](https://www.npmjs.com/package/@udibo/oauth2) [![JSR version](https://jsr.io/badges/@udibo/oauth2)](https://jsr.io/@udibo/oauth2) [![CI](https://github.com/udibo/oauth2/actions/workflows/ci-cd.yml/badge.svg?branch=main)](https://github.com/udibo/oauth2/actions/workflows/ci-cd.yml?query=branch%3Amain) [![Coverage](https://codecov.io/gh/udibo/oauth2/branch/main/graph/badge.svg)](https://codecov.io/gh/udibo/oauth2) [![License: MIT](https://img.shields.io/npm/l/@udibo/oauth2)](https://github.com/udibo/oauth2/blob/main/typescript/LICENSE) [![npm downloads](https://img.shields.io/npm/dw/@udibo/oauth2)](https://www.npmjs.com/package/@udibo/oauth2) [![Node.js version](https://img.shields.io/node/v/@udibo/oauth2)](https://www.npmjs.com/package/@udibo/oauth2)

Add OAuth 2.0 and OpenID Connect to JavaScript and TypeScript applications.
Use `@udibo/oauth2` to sign users in, call or protect an API, or host an
authorization server. The package includes Hono middleware, React bindings
and optional login flows over your own database.

On Node.js, run `npm install @udibo/oauth2` and
[save the JavaScript worker example as `worker.mjs`](https://www.udibo.com/docs/oauth2/typescript/quickstart#call-an-api-from-a-nodejs-worker).
Run `node worker.mjs` to call an API in memory. The example needs no
TypeScript compiler or external account.

The package also connects your app to Udibo's managed identity service, which
requires a Udibo account, which you can
[create here](https://www.udibo.com/create-account). The self-hosted examples run locally without a hosted account.

Before updating, follow the [TypeScript upgrade guide](https://github.com/udibo/oauth2/blob/main/typescript/docs/upgrade-to-1.0.md).

## Choose your path

To try sign-in before choosing where to host it, [run a local provider and
a Hono app from npm](https://www.udibo.com/docs/oauth2/typescript/quickstart#start-from-npm-no-account).
Then [compare who runs the server and stores the user accounts](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

| Your application needs | Start here |
| --- | --- |
| Udibo to handle sign-in | [Use Udibo's identity service](https://www.udibo.com/docs/oauth2/typescript/guides/use-udibo) — requires a Udibo account |
| Its own login and authorization server | [Run the quickstart](https://www.udibo.com/docs/oauth2/typescript/quickstart), then [host authorization for your app](https://www.udibo.com/docs/oauth2/typescript/guides/host-an-authorization-server) |
| An API that accepts access tokens | [Protect an API](https://www.udibo.com/docs/oauth2/typescript/guides/protect-an-api) |
| A React application with server-held tokens | [React Router starter](https://www.udibo.com/docs/oauth2/typescript/templates/react-router) |

[Documentation index](https://github.com/udibo/oauth2/blob/main/typescript/docs/index.md) ·
[API reference](https://jsr.io/@udibo/oauth2/doc) · [Examples](#examples) ·
[Agent documentation](#for-coding-agents)

## Install

The package supports Node.js 22 and later and ships ESM with type declarations.
It is published to npm, and to [JSR](https://jsr.io/@udibo/oauth2) as
TypeScript source:

```sh
npm install @udibo/oauth2   # or: pnpm add @udibo/oauth2
npx jsr add @udibo/oauth2   # or, with Deno: deno add jsr:@udibo/oauth2
```

`hono`, `react`, and `react-dom` are optional peer dependencies. Install the
ones for the entrypoints you import: `hono` for the `/hono/*` adapters, `react`
and `react-dom` for `/react` and `/react/components`. Install `vitest` for the
`/testing/contract` and `/hono/bff/testing` suites. The `/express/*` adapters need no extra
dependency: they accept the request and response of Express 4 or 5. Import the
part you use; there is no root barrel or default export.

## Issue a token to a worker in TypeScript

With Node.js 22.18 or later, save this as `issuer.mts` and run `node issuer.mts`. It registers a worker
with a temporary secret and submits a client credentials request directly
to the in-memory server. It runs without opening a port or creating an external account.

```ts
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const issuer = "https://issuer.example";
const secret = randomUUID();
const server = await createMemoryAuthorizationServer({
  issuer,
  clients: [{ client: { id: "reports", grants: ["client_credentials"] }, secret }],
});
const basic = Buffer.from("reports:" + secret).toString("base64");
const response = await server.fetch(issuer + "/oauth2/token", {
  method: "POST",
  headers: { Authorization: "Basic " + basic },
  body: new URLSearchParams({ grant_type: "client_credentials" }),
});
assert.equal(response.status, 200);
const token = await response.json();
assert.equal(token.token_type, "Bearer");
console.log(response.status, token.token_type);
```

Expect `200 Bearer`. This token identifies the worker. For a person signing
in, use authorization code with PKCE and enable OpenID Connect when the
client needs an ID token. The test stores disappear when the process exits.

To use your own database, [implement the authorization server's storage interfaces](https://www.udibo.com/docs/oauth2/typescript/guides/host-an-authorization-server#the-seams-your-entities-your-storage).
Run the [Vitest storage contracts](https://www.udibo.com/docs/oauth2/typescript/guides/testing#persistent-storage-contracts)
against an isolated database. The token suite calls `revoke` eight times
concurrently for one refresh token. Exactly one call should return `true`.

## Choose an integration

| What you need | How to add it |
| --- | --- |
| An Express token endpoint | [Mount the handler before body parsers](https://github.com/udibo/oauth2/blob/main/typescript/docs/guides/express.md) |
| A Node.js OAuth2 client | [Call an API from a JavaScript worker](https://www.udibo.com/docs/oauth2/typescript/quickstart#call-an-api-from-a-nodejs-worker) or [test a simulated PKCE callback](https://www.udibo.com/docs/oauth2/typescript/guides/use-udibo#test-server-side-pkce-in-typescript) |
| A Passport.js OAuth2 client in Express | [Test callback state and PKCE](https://github.com/udibo/oauth2/blob/main/typescript/docs/guides/passport.md) |
| An app with sign-in, consent and its own issuer | [Run the Hono example](https://www.udibo.com/docs/oauth2/typescript/examples/hono/app-with-own-auth) |
| A TypeScript OpenID Connect provider | [Configure signing keys, discovery, JWKS and UserInfo](https://www.udibo.com/docs/oauth2/typescript/guides/host-an-authorization-server#turning-on-oidc-issuance) |
| A client using your existing provider | [Keep your issuer and replace the client integration](https://www.udibo.com/docs/oauth2/typescript/guides/adopt-with-your-current-provider) |

## Protect an API

This Hono API accepts JWT access tokens from your issuer and requires the
`profile` scope. The [API protection guide](https://www.udibo.com/docs/oauth2/typescript/guides/protect-an-api)
covers token introspection and scope checks.

```ts
import { Hono } from "hono";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";

const tokenService = new JwksTokenReader({
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) => (claims.sub ? { id: claims.sub } : undefined),
});
const api = new HonoResourceServer({
  services: { tokenService },
});

const app = new Hono();
app.get("/api/me", api.protect("profile"), (c) =>
  c.json(api.getContext(c).user),
);
```

## Standards

The package implements these specifications, with the limits noted:

- [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) OAuth 2.0: authorization
  code, client credentials, refresh token, and password grants; no implicit grant.
- [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) bearer tokens in the
  `Authorization` header or a form body, with `WWW-Authenticate` challenges.
- [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) PKCE, `S256` unless you
  register other methods.
- [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) revocation,
  [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) introspection,
  [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) server metadata, and
  [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) device authorization.
- [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) `iss` in authorization
  responses. `DirectClient` and the BFF check it when the client is configured
  with an `issuer`, and so do the external sign-in connectors.
- [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens, opt-in;
  access tokens are opaque by default.
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html):
  the authorization code flow, ES256 ID tokens (RS256 per client), `nonce`, UserInfo, and the
  `prompt`, `max_age` and `acr_values` controls, with `auth_time` and `acr` in
  the ID token. Your login callback performs any re-authentication they need,
  and there is no `claims` request parameter.
- OpenID Connect [Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)
  and [RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html).
- [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html),
  as a receiver in the BFF only. You supply the `logout_token` verifier, and the
  server sends no logout tokens.

## How the pieces fit

For a browser app, use a backend-for-frontend (BFF), so tokens stay on the
server. `BffClient` connects the browser to it, and the React adapter uses that
same client:

1. The browser starts sign-in at your BFF, which redirects it to the issuer's
   authorization endpoint.
2. The user signs in, and the issuer redirects back with a code and `state`.
3. The BFF exchanges the code, with PKCE and client authentication, for tokens.
4. The BFF keeps the tokens and sets an HttpOnly session cookie.
5. Later requests carry the cookie; the BFF calls your API with the access
   token and returns the data.

The [BFF guide](https://www.udibo.com/docs/oauth2/typescript/guides/use-udibo#how-sign-in-flows) has this flow as a
sequence diagram.

`DirectClient` is for a process that holds tokens: your backend, a CLI, a native
app, or a public browser client. Supply a client secret only on the server.
`HonoAuthorizationServer` issues tokens when your app hosts its own
authorization server. The framework-independent core accepts standard `Request`
and `Response` objects; Hono adapters add routing and middleware.

For app-owned login, `verifyCaptcha` checks a bot-challenge token from a
`CaptchaProvider` you supply before your route calls `IdentityService`; see the
[CAPTCHA route example](https://www.udibo.com/docs/oauth2/typescript/guides/add-login#captcha-at-the-route-boundary).

## Examples

From the `typescript/` directory of a checkout of this repository, with Node.js
26 and pnpm, install the workspace and start the example:

```sh
pnpm install
pnpm build
pnpm --filter example-app-with-own-auth start
```

Open <http://localhost:8001/> and sign in as `user` / `password`. The
[quickstart](https://www.udibo.com/docs/oauth2/typescript/quickstart) explains what to try and which files to read.
All demo credentials, in-memory stores, and local HTTP settings are for
development.

| Example | Demonstrates |
| --- | --- |
| [Hono with own auth](https://www.udibo.com/docs/oauth2/typescript/examples/hono/app-with-own-auth) | App login, OAuth2 server, BFF, and protected API in one process |
| [Hono with external auth](https://www.udibo.com/docs/oauth2/typescript/examples/hono/app-with-external-auth) | Delegated sign-in, token introspection, and a BFF proxy |
| [Standalone API](https://www.udibo.com/docs/oauth2/typescript/examples/hono/api-service) | Bearer-token validation without a frontend |
| [Document lookup](https://github.com/udibo/oauth2/blob/main/typescript/examples/document-lookup.ts) | Filter a SQLite query by permission and count requests per page |

After building, run `node examples/document-lookup.ts` to try
[`POST /api/check/lookup`](https://www.udibo.com/docs/oauth2/typescript/guides/testing#filter-a-document-list)
with the in-memory tenant. It needs no account or running services.

## Package entrypoints

All paths below start with `@udibo/oauth2`. Each entrypoint has typed API docs
and examples in the [reference](https://jsr.io/@udibo/oauth2/doc).

| Subpath                         | Purpose                                                                                         |
| ------------------------------- | ----------------------------------------------------------------------------------------------- |
| `/client`                       | `BffClient`, `DirectClient`, token storage, discovery caching                                   |
| `/server`                       | Shared models, errors, scope types, and service contracts                                       |
| `/server/authorization`         | Authorization server, grants, token/code services, signing keys                                 |
| `/server/resource`              | Resource server, introspection and JWKS token readers                                           |
| `/server/public-suffix`         | Public Suffix List checks for optional wildcard redirect registration                           |
| `/hono/authorization-server`    | Hono authorization endpoints                                                                    |
| `/hono/resource-server`         | Bearer authentication and scope middleware                                                      |
| `/hono/bff`                     | BFF routes, server-held tokens, session and pending-login stores                                |
| `/express/bff`                  | Sign-in routes, page sessions and an authenticated API proxy for Express                         |
| `/express/authorization-server` | Express authorization endpoints                                                                 |
| `/express/resource-server`      | Bearer authentication and scope middleware for Express                                          |
| `/identity`                     | App-owned signup, login, password reset, email verification, passwordless, and protection hooks |
| `/identity/mfa`                 | TOTP, recovery codes, and MFA storage contract                                                  |
| `/identity/passkeys`            | Passkey registration and sign-in. Install the optional `@simplewebauthn/server` peer                        |
| `/identity/external`            | Social and external OIDC sign-in for your own login pages                                       |
| `/identity/migration`           | Verify imported password hashes and upgrade them at login                                       |
| `/hono/identity`                | Hono routes for `IdentityService`                                                               |
| `/hono/log`                     | Request logger and URL helper that redact every query value                                     |
| `/react`                        | Context, hooks, authentication guards, and callback handling                                    |
| `/react/components`             | Optional forms for login, signup, password reset, and MFA                                       |
| `/crypto`                       | Random tokens, hashing, encoding, authenticated encryption                                      |
| `/url`                          | Safe return paths and login continuation                                                        |
| `/testing`                      | [Test app routes](https://www.udibo.com/docs/oauth2/typescript/guides/testing#application-routes) with an in-memory issuer |
| `/testing/contract`             | Tests for app-owned service and storage implementations                                         |
| `/hono/bff/testing`             | BFF session fixtures and session-store contract tests                                           |
| `/react/testing`                | Mock clients and providers for component tests                                                  |

## Runtime support

The library uses Web APIs and runs on Node.js 22 and later. CI runs the
complete suite on Node 22, 24, and 26 on Linux, and on Node 26 on Windows and
macOS. It also packs the npm tarball, installs it into an empty project, type
checks a consumer of every entrypoint, and imports each one on Node.

Node.js is the supported server runtime. The checks below cover version
0.133.1 on 2026-12-26 with Deno 2.9.9 (npm and JSR), Bun 1.5.0 and local
Cloudflare Workers (Wrangler 4.177.0, compatibility date 2026-12-17).
See [stability](https://www.udibo.com/docs/oauth2/typescript/stability#runtime-support)
for the test scope and CI coverage.

| Surface | Node 22+ | Browser | Deno and Bun | Workers |
| --- | --- | --- | --- | --- |
| `/client`, `/react`, `/react/components` | Tested, including SSR | Client code only | DPoP and SSR | DPoP and SSR in both modes |
| `/server`, `/server/*`, `/hono/authorization-server`, `/hono/resource-server` | Tested | Backend only | Token issuance and validation | Same in both modes |
| `/hono/bff` | Tested | Backend only | Browser flow | Both modes with `fetch_redirect_error` |
| `/identity`, `/hono/log` | Tested | Backend only | Passwords and log redaction | Require `nodejs_compat` |
| `/identity/migration`, `/identity/external`, `/identity/mfa`, `/identity/passkeys`, `/hono/identity` | Tested | Backend only | PBKDF2, cache, TOTP, passkeys and sign-in route | Same in both modes |
| `/express/bff`, `/express/authorization-server`, `/express/resource-server` | Tested | Backend only | Login redirect, token and API | Use `nodejs_compat` and a Node HTTP bridge. Only the last two import without it |
| `/crypto`, `/url`, `/clock` | Tested | See individual APIs | Hash, return URL and time | Same in both modes |
| `/testing`, `/react/testing` | Tested | Not supported | Memory stores and mock provider | Both modes, for tests only |
| `/testing/contract`, `/hono/bff/testing` | Tested with Vitest | Not supported | Use npm with Vitest | Run outside the Worker |
| `udibo-oauth2` command | Tested | Not supported | Not supported | Not supported |

For Workers, set this line in `wrangler.toml` to enable Node compatibility
and let the BFF refuse redirects during key retrieval.

```toml
compatibility_flags = ["nodejs_compat", "fetch_redirect_error"]
```

| Edge middleware | Local result for `/client`, `/hono/bff`, `/server/resource`, `/hono/resource-server`, `/crypto` and `/url` |
| --- | --- |
| Next.js 16.5.3 Edge Middleware | Hash and return URL checks passed. Chromium also completed sign-in, protected page and API access, refresh and sign-out with Node handlers and Edge Middleware |
| Astro 7.5.3 with `@astrojs/cloudflare` 15.0.0 | Loaded in local preview. Hash and return URL checks passed |
| Nuxt 4.7.1 server middleware on Workers | Same checks passed with Node compatibility. Without it the Nitro bundle needed `node:events` |

Astro and Nuxt checks did not include a complete sign-in. To sign in
and call a separate API locally, follow the
[Next.js](https://www.udibo.com/docs/oauth2/typescript/guides/nextjs#run-the-full-app-in-a-browser),
[Workers](https://www.udibo.com/docs/oauth2/typescript/guides/cloudflare-workers),
[Deno](https://www.udibo.com/docs/oauth2/typescript/guides/deno) or
[Bun](https://www.udibo.com/docs/oauth2/typescript/guides/bun) guide.

The `udibo-oauth2` development command prints OIDC signing keys (`oidc keygen`),
rotates them (`oidc rotate`) and runs a [local identity provider](https://www.udibo.com/docs/oauth2/typescript/guides/run-a-local-identity-provider)
(`idp dev`). Nothing on the library path imports it.

## Before deploying

Use the [application deployment guide](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md) and
[deployment checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md). Keep PKCE, state,
confidential-client authentication, and CSRF checks enabled. Replace development
stores with persistent implementations where needed, and run the exported
contract tests against those implementations.

Read [known limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md) for token-revocation,
cookie-session, OIDC, and optional-protection behavior. Identity feature
examples apply to apps hosting their own login; Udibo clients use the hosted
sign-in flow.

## Upgrading

The package is pre-1.0, so a minor release may contain breaking changes. Each
release lists them under **⚠ BREAKING CHANGES** in [CHANGELOG.md](https://github.com/udibo/oauth2/blob/main/typescript/CHANGELOG.md).
The [stability policy](https://www.udibo.com/docs/oauth2/typescript/stability) says what counts as public API and
what a patch release preserves.

## For coding agents

Start with [llms.txt](https://github.com/udibo/oauth2/blob/main/typescript/llms.txt) for the task-to-guide map and integration rules.
Use [llms-full.txt](https://github.com/udibo/oauth2/blob/main/typescript/llms-full.txt) when a single documentation download is
useful. It is generated from the same guides developers read. Prefer the
exported types and [extension reference](https://www.udibo.com/docs/oauth2/typescript/extension-points) when
implementing a custom store or callback.

## Contributing and security

Run `pnpm check` and `pnpm test` before proposing changes. See
[CONTRIBUTING.md](https://www.udibo.com/docs/oauth2/typescript/contributing) for development conventions,
[SECURITY.md](https://www.udibo.com/docs/oauth2/typescript/security) for private vulnerability reports, and
[CHANGELOG.md](https://github.com/udibo/oauth2/blob/main/typescript/CHANGELOG.md) for release history.
