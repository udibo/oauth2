# Stability & Breaking-Change Policy

How `@udibo/oauth2` versions, what counts as breaking, and what users can rely
on. Use this policy to decide when to upgrade and which migration notes to
review.

## Versioning

Releases follow [semantic versioning](https://semver.org/), cut automatically by
semantic-release from Conventional Commits (see
[CONTRIBUTING.md](../CONTRIBUTING.md)). Nobody hand-picks version numbers.

### While 0.x

- A **minor** (`0.X.0`) may contain breaking changes. Every breaking change is
  marked `feat!:`/`fix!:` in the commit, called out in the changelog with a
  migration note, and never lands silently.
- A **patch** (`0.x.Y`) preserves the public API, subject to the security-fix
  policy below.
- This is enforced, not just described: `.releaserc.json` maps
  `{ "breaking": true, "release": "minor" }`, so a `feat!:` commit cuts a minor
  rather than a major, and a packaging test pins that mapping. Moving to 1.0 is
  a deliberate decision, not a side effect of a breaking commit.

Before changing versions, check the [deployment order](https://github.com/udibo/oauth2/blob/main/docs/upgrades/README.md).
Upgrading from 0.104 or later? [Check which changes affect your
application](upgrade-to-1.0.md). For 0.103 or earlier, start with
[the cross-language upgrade guide](upgrade-to-the-standard.md).

If you use encrypted BFF cookies and upgrade from before 0.34.0, deploy
all instances together or drain the old ones before switching traffic.
The two versions cannot read each other's session or pending sign-in
cookies, even with the same secret. Users must sign in again and restart
any sign-in already in progress. See the [0.34.0 release notes](../CHANGELOG.md).

### From 1.0

- Breaking changes ship only in **majors**, batched rather than dribbled.
- Anything removed in a major must have been deprecated (documented + JSDoc
  `@deprecated` with the replacement named) for at least one minor beforehand.
- Minors and patches are additive or corrective only.

## Runtime support

The supported runtime is Node.js 22 and later. CI runs the complete test suite
on Node 22, 24, and 26, and smoke-tests the packed npm tarball from a clean
consumer: it type checks every entrypoint under NodeNext resolution and imports
each one. On Node 22 it installs the tarball with the bundled npm 10, then runs
that consumer on npm 11, because npm 10 can crash resolving a Vitest pin (see
[Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#typescript-runtime)).
The `/testing/contract` and `/hono/bff/testing` suites require Vitest,
an optional peer dependency. The fixtures in `/testing` and `/react/testing`
work without Vitest. The `udibo-oauth2` command is Node-only.

Client and React exports are intended for browser use. Server exports belong on
the backend, where client secrets and token storage can remain private.

The legacy-password symbols live in `/identity/migration`; `/identity` does not
re-export them. Narrowing a documented runtime target or removing an exported
subpath is a compatibility change.

### Deno, Bun and Cloudflare Workers

The [runtime table](../README.md#runtime-support) records local measurements
on 2026-12-26. CI smoke-tests the packed npm package on Deno, Bun and
local Workers. Deno and Bun also run the TypeScript server harness against
the shared server suite. The scheduled Workers browser check runs the
[published-package guide](guides/cloudflare-workers.md). The JSR and edge
middleware results are manual checks. Use Node for a supported server or
to run the local identity provider.

We installed 0.133.1 in clean consumers on Deno 2.9.9 (npm and JSR), Bun
1.5.0 (npm) and local Workers (npm, Wrangler 4.177.0, workerd 1.20261217.1,
compatibility date 2026-12-17). Check the version in your lockfile. Deno's
dependency age filter can delay a new release. All 27 code entry points
loaded on Deno and Bun. The additional `/package.json` export is npm
metadata and is absent on JSR. The server harness passed all 189 shared
server checks on both Deno and Bun.

The following checks passed on Deno, Bun and local Workers with Node
compatibility enabled.

- A Hono authorization server issued a client credentials token using
  in-memory stores. A separate Hono API verified an ES256 access token
  against a fixture JWKS, checked its DPoP proof and refused a replay.
- In Chromium, the Hono BFF signed in against the local Node provider,
  refreshed the token, proxied UserInfo and signed out. The [Deno](guides/deno.md),
  [Bun](guides/bun.md) and [Next.js](guides/nextjs.md) guides use encrypted
  session cookies and a separate API. The [Workers guide](guides/cloudflare-workers.md)
  uses a SQLite-backed Durable Object per session with refresh locking.
- Password hashing and verification accepted the correct password and
  rejected a wrong one. We also checked legacy PBKDF2 verification,
  passkey registration and authentication with a software authenticator,
  TOTP, discovery caching, a sign-in handler with a stub service and log
  redaction. The cache check did not exercise an external provider.
- Express issued a token, protected a route and redirected to login. On
  Workers we used `httpServerHandler` from `cloudflare:node`. Prefer Hono
  for a Fetch handler. The full browser flow used Hono.
- React rendered a sign-in form with the mock provider and OAuth hook.
  Utility checks covered SHA-256, a return URL, the clock and a public suffix.

#### Workers configuration

Set `fetch_redirect_error` for the BFF in either mode. Without it the
runtime rejected `redirect: "error"` when fetching the issuer's public
keys, and the callback returned 400. Keep redirect refusal enabled.

At this compatibility date Node compatibility is on by default. With both
`no_nodejs_compat` and `no_nodejs_compat_v2`, the API, browser flow, passkey
checks, TOTP, discovery cache, sign-in route, React and utility checks still
passed. These limits apply when opting out.

- `/testing` and `/identity/migration` passed in-memory issuance and both
  memory-store and legacy password checks using Workers' native
  `crypto.subtle.timingSafeEqual`.
- Enable Node compatibility for `/identity` (synchronous sign-in link
  hashing), `/hono/log` (async context) and Express (Node HTTP and streams).
  The Express authorization and resource adapters imported without it.
  Imports alone do not provide an HTTP server.

These were local runs only. They do not measure deployed CPU limits,
storage durability or behavior across isolates.

#### Test runners

Vitest 5.1.2 ran the lockout store contract and a BFF test session round
trip on Deno and Bun with npm. With JSR, Deno imported both test modules
but Vitest could not resolve the Deno import map. Use the npm package for
those tests. Keep Vitest outside the Worker. Importing the suites there
hit a global timer during startup or a missing `node:timers/promises`
module with Node compatibility disabled.

## What is public API

- Every subpath export listed in `package.json` `exports` (and in `jsr.json`),
  and every symbol those modules export, including their documented types. The
  `udibo-oauth2` command and its subcommands (`oidc keygen`, `oidc rotate`, `idp dev`) are
  public too.
- The **wire behavior** of the servers and adapters: endpoint request/response
  shapes, error codes, and challenge headers are API — a change that breaks a
  conforming OAuth2/OIDC client is a breaking change even if no TypeScript
  signature moved. Accepting a request that used to be refused, such as an
  authorization request sent as a form `POST`, is additive.
- The documented storage/service seams (`ClientService`,
  `TokenStore`, `IdentityUserStore`, `RateLimitStore`, …): **adding a
  required member is breaking**; adding an optional member is not.

Not public API: anything under `src/` not reachable from an export, test
helpers' internals, and the example apps.

## Security exceptions

A security fix may tighten behavior in a patch (e.g. stricter validation of a
malformed input) when the previous behavior was a vulnerability. If a security
fix must break a documented API, it ships as the smallest honest semver bump
with a prominent changelog notice — we do not sit on a vulnerability to wait for
a major.

## What we promise not to do

- Remove or paywall a shipped capability (MFA and core auth stay free — standing
  product commitment).
- Rename exports without a deprecation window (post-1.0).
- Change defaults to something less secure. Defaults only ever tighten, and a
  tightening default is documented as breaking.
