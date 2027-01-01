# Test your authentication integration

Test application decisions, persistent adapters, and browser flows separately.
The package's protocol tests do not prove your registered callbacks, database
transactions, reverse proxy, or app authorization rules are configured
correctly.

## Application routes

For an app that exports its token reader or client instance, stub the relevant
method with `vi.spyOn` from [Vitest](https://vitest.dev/) to exercise accepted tokens, rejected tokens,
and issuer failures. Avoid a global fetch stub that also intercepts unrelated
application traffic. For a protocol integration test, inject fetch through the
client/reader constructor or run the
[local identity provider](run-a-local-identity-provider.md).

For an API, [choose how to validate access tokens](protect-an-api.md).
Then [test the audience and scope checks in Fastify](fastify.md) or
[check expiry with a shared clock](#control-time).

With JavaScript enabled, open the [JWT decoder](https://www.udibo.com/tools/jwt).
Choose **Use example**, then **Decode and verify**. Compare the claims
with the Fastify example. The signature matches the sample key and
the scope includes `reports:read`, but `aud` is `reports`. The route
requires `https://reports.example` and must reject the sample.

| Helper                                                            | Purpose                                                               |
| ----------------------------------------------------------------- | --------------------------------------------------------------------- |
| `createMemoryAuthorizationServer` from `/testing`                 | Run the real protocol implementation with isolated in-memory services |
| `createFakeTenant` from `/testing`                                | Test a tenant in memory or serve it on a loopback port                |
| `createAuthenticatedTestSession` from `/hono/bff/testing`         | Register an access token and create a corresponding BFF session       |
| `createTestSession` from `/hono/bff/testing`                      | Seed a session for BFF session-endpoint tests                         |
| `createMockBffClient`, `MockOAuth2Provider` from `/react/testing` | Render React behavior with controlled auth state                      |

A protected BFF request needs both a session and an access token accepted by the
resource server. The following test assumes you have constructed an isolated app
and its token service:

```ts
import { expect, test } from "vitest";
import { Scope } from "@udibo/oauth2/server";
import { createAuthenticatedTestSession } from "@udibo/oauth2/hono/bff/testing";
import type { HonoBff } from "@udibo/oauth2/hono/bff";
import type { TokenStore } from "@udibo/oauth2/server/authorization";
import type { Hono } from "hono";

declare const app: Hono;
declare const bff: HonoBff;
declare const tokenService: TokenStore<
  { client: { id: string }; user: { id: string } }
>;

test("an authenticated user can read the protected route", async () => {
  const cookie = await createAuthenticatedTestSession(bff, {
    tokenService,
    client: { id: "app" },
    user: { id: "user-1" },
    scope: new Scope("read"),
    claims: { sub: "user-1" },
  });
  const response = await app.request("/api/me", {
    headers: { cookie, [bff.csrfHeaderName!]: "1" },
  });
  expect(response.status).toBe(200);
  await response.body?.cancel();
});
```

Use the same token service that the app's resource server validates against. For
a custom persistent session store, seed through that store's test setup. Also
cover no session, insufficient scope, and a user trying to access another user's
record. Keep the CSRF guard enabled in tests that claim to exercise browser
credential handling.
When replacing a client library, [repeat the sign-in and API checks
against the same issuer](adopt-with-your-current-provider.md#verify-phase-a).

## An app built on a Udibo Identity tenant

An app that signs in against a Udibo Identity tenant reads more than a token:
the `permissions` claim, the organization the person picked at sign-in, the
caller's `GET /api/memberships`, and the tenant's answers to `POST /api/check`,
`POST /api/check/batch` and `POST /api/check/lookup`.
`createFakeTenant` answers all of them with the shapes a tenant uses, so the
app's own routes can be tested without the identity service. For an in-process
test, pass requests directly to `tenant.fetch(request)`. If the app needs
a socket, serve the tenant on a loopback port and point the app's issuer
at that origin. This example selects the user who signs in.

```ts
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { createFakeTenant } from "@udibo/oauth2/testing";

const server = serve({
  fetch: (request) => tenant.fetch(request),
  hostname: "127.0.0.1",
  port: 0,
});
if (!server.listening) await once(server, "listening");
const { port } = server.address() as AddressInfo;
const tenant = await createFakeTenant({ issuer: `http://127.0.0.1:${port}` });

await tenant.addClient({
  id: "my-app",
  secret: "test-secret",
  redirectUris: ["http://localhost:8000/auth/callback"],
});
await tenant.addUser({ id: "ada", username: "ada" });
tenant.addOrganization({ id: "org-acme", slug: "acme" });
tenant.addMember("org-acme", "ada", { permissions: ["projects:archive"] });
tenant.signInAs("ada", { organizationId: "org-acme" });

server.close();
```

The next authorization request authenticates as whoever `signInAs` named, with
no hosted page and no consent step; a credential keeps the organization it was
issued in across refreshes, and stops answering for it once `removeMember` ends
the membership. Register a resource type and add grants to exercise
resource-level answers, or register the client with `accessTokenFormat: "jwt"`
and an `audience` to test a resource server that validates locally against the
tenant's JWKS. `issueAccessToken` mints a token directly, for an API test that
does not need the browser flow. Introspection answers a confidential client, one
registered with a `secret`, only about the tokens issued to it; any other caller
gets `active: false`, as from a tenant.

To see which URLs the reader calls, [trace discovery and key lookup
in Node.js](protect-an-api.md#where-does-a-nodejs-api-get-the-public-key-for-a-jwt).
The example checks two tokens without starting an HTTP server.

Before testing sign-in against a real tenant,
[register your application and its exact callback URL](use-udibo.md#what-you-need).
Use separate credentials for development and production.

### Filter a document list

Run the [document lookup example](https://github.com/udibo/oauth2/blob/main/typescript/examples/document-lookup.ts)
from `typescript/` with Node.js 26. It uses the fake tenant in process
and an in-memory SQLite database. No hosted account or keys are needed.

```sh
pnpm install --frozen-lockfile
pnpm build
node examples/document-lookup.ts
```

Send the person's bearer token to `POST /api/check/lookup` with
`{ "permission": "documents:read", "resource": { "type": "document" }, "limit": 2 }`.
The token identifies the signed-in person. Supplying a `subject` or a
`resource.id` returns HTTP 400. The response includes the caller's ID,
permission and resource type. Each lookup page costs one request and lists
distinct resource IDs in UTF-8 byte order. The default limit is 100 and the
maximum is 1,000.
When seeding grants with `tenant.grant`, use IDs that Identity accepts so each
cursor can be used on the next page. IDs must be well-formed Unicode strings
of 1 to 255 UTF-16 code units without ASCII control characters.

- With `tenantWide: false`, collect `ids` across pages, passing each
  `nextCursor` back unchanged as `cursor` until it is `null`. Restrict the
  app's query to those IDs before sorting and paging. An empty set admits
  nothing. A failed request aborts the listing.
- With `tenantWide: true`, stop paging and omit the ID restriction. Keep
  the app's own filters. The response still lists only explicit grants,
  even though the caller can also read documents without a grant.

The example asks afresh for each application page. The reader has four
distinct IDs across two lookup pages, including one removed document.
The app returns three titles in two pages, each costing two lookup requests
and one SQL query. The guest's empty page and each tenant-wide editor page
cost one lookup request and one query each. Token issuance is outside the
count. The list itself needs no per-row requests.

For a tenant that implements lookup, pass `supportsLookup: true` to
`runTenantContractTests` alongside `setup`. The TypeScript fake runs these
checks. They compare the visible documents with individual `/api/check`
decisions and test pagination and refusals. Omit the option for a tenant
that implements only single and batch checks. Its suite keeps the same
fixtures and sends no lookup requests.

### Organization and account APIs

The fake also answers the two APIs an app calls with the signed-in person's own
token:

- **The organization API** under `/api/organizations`. It creates an
  organization owned by its creator, lists the caller's organizations and
  members, and handles renames, deletes, invitations, offers and accepting them,
  and revoking a tier. Any member can read the organization and its members. An
  `owner` or `admin` manages it, and anyone below that gets the same `404` on
  those actions, whatever the reason. An `admin` asking to delete the
  organization, or to offer or revoke the `owner` tier, gets `403`. An
  invitation to the address of someone already in the tenant becomes a pending
  membership. Any other address gets an invitation, which only the verified
  holder of that address can accept. `defineOrganizationRole` adds a tenant-wide
  role beside the built-in tiers and returns its id. Invitations may offer it by
  slug, `member-roles` lists it with that id, and a manager grants it to an
  accepted member through `POST …/members/:userId/roles`, lists what a member
  holds with `GET …/members/:userId/roles`, and takes it away with
  `DELETE …/members/:userId/roles/:roleId`. The role's `permissions` then answer
  inside that organization only. Repeat `?permission=` on `member-roles` to list
  only the roles conferring at least one of those keys, as an app does on a
  tenant several products share. The built-in tiers are always listed, a role
  is listed for each product whose keys it carries, and a comma-joined value is
  one key, so it matches nothing. An empty value, or more than 500 keys, is
  refused `400`. `deregisterPermission` removes a key from the tenant's
  registry: no role, person, membership or grant confers it after that, and no
  role is listed for it. When a manager revokes someone's last accepted
  role in an organization, the membership ends with everything it carried there:
  the application roles, the permissions `addMember` seeded, and the offers
  still open to them, pending memberships and invitations to their address
  alike. Rejoining grants only what the new offer names.
- **The account API** under `/api/account`: the person's own metadata bucket,
  their login sessions, and their linked accounts. Every authorization request
  is a sign-in that starts a new login session and sets a cookie on the tenant's
  origin naming it. A request that sends the cookie back, as the same browser
  does, continues that session while it is live and belongs to the person
  `signInAs` chose, so a person has as many devices as browsers. Name a new
  session's device with `signInAs(id, { userAgent, ipAddress })`, seed metadata
  with `userMetadata`, add linked accounts with `linkAccount`, and set
  `hasPassword: false` to test the refusal to disconnect someone's last way in.

It also answers the app's own machine credential, the way a tenant answers a bot
the app runs. Register a client with `grants: ["client_credentials"]`, a
`secret`, and a `scopes` allowlist. A tenant requires the allowlist of such an
application, and `addClient` refuses to go without it. Only a confidential
client may use that grant (RFC 6749 §4.4), so one registered without a secret is
refused `401 invalid_client`. The token endpoint issues a confidential one a
token that names no person, with no refresh token; its scope vocabulary is
`identity:organizations:read` and `identity:organizations:write`, narrowed by
that allowlist, and any other scope, an OIDC scope included, is refused
`invalid_scope`. An `organization_id` is accepted on the `refresh_token` grant
alone. That token is refused `403` wherever the tenant answers for a person, and
`401` at UserInfo. Register the client with
`machinePermissions: ["resource_grants.read"]`, as a tenant administrator would
assign it, and `GET /api/resource-grants?type=…&id=…` under its token lists who
holds a grant on that one resource, each row naming its holder and its role. A
grant's `role` is the slug it is listed under, with the name
`defineOrganizationRole` gave it; it defaults to a slug built from the grant's
permissions, and a built-in tier is listed as `builtInRole` with no `roleId`. A
person's token is refused `403` there, and a machine token without the
permission or the `identity:organizations:read` scope gets `404`.

A login session and the credentials issued from it are tied together only for a
first-party application, which is what `addClient` registers unless you pass
`type: "third-party"`. For a first-party application:

- Signing in again in the same browser revokes the credentials that session
  issued before.
- Revoking one of its tokens at the revocation endpoint, as a sign-out does,
  ends the session.
- Ending the session revokes its credentials.

A third-party application's credentials only name the session they came from as
the caller's current one. Revoking them leaves the session alone, and they
outlive it.

The same contract suite runs these answers against the fake and against the real
identity service, so both give the same shapes and refusals. The fake still does
not do everything a tenant does. It has no hosted pages and no management API.
Its organization API grants members only tenant-wide roles, and nobody in it
holds a built-in role as an application role, so revoking one is refused `403`.
It does not let an organization define its own roles. It lists resource grants
but does not place or revoke them over HTTP. It has no policy: no MFA, no
lockout, no rate limits and no session limits. Test those against a real tenant.

## Control time

Everything in the package that reads the current time takes a `clock` option:
the authorization and resource servers, grants, token services, token readers,
`DirectClient`, the identity services, `HonoBff` and its stores, and the
in-memory services in `@udibo/oauth2/testing`. It defaults to the real clock.
Pass one `ManualClock` to the issuer and API to test access token validation
on either side of expiry. With Node.js 22.18 or later, install
`@udibo/oauth2`, save the program as `expiry.mts` and run `node expiry.mts`.
The test uses the in-memory issuer's token store. No requests leave the process.

```ts
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { InvalidTokenError } from "@udibo/oauth2/server";
import { ResourceServer } from "@udibo/oauth2/server/resource";
import { ManualClock, createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const clock = new ManualClock(Date.UTC(2030, 0, 1));
const oauth = await createMemoryAuthorizationServer({ clock });
const secret = randomUUID();
await oauth.addClient({ id: "app", grants: ["client_credentials"] }, secret);
const issued = await oauth.fetch("http://localhost/oauth2/token", {
  method: "POST",
  headers: { authorization: "Basic " + btoa("app:" + secret) },
  body: new URLSearchParams({ grant_type: "client_credentials" }),
});
assert.equal(issued.status, 200);
const token = await issued.json();
assert.ok(token.expires_in > 0);

const api = new ResourceServer({ clock, services: oauth.services });
const input = new Request("https://api.example/reports", {
  headers: { authorization: "Bearer " + token.access_token },
});
clock.advance(token.expires_in * 1000 - 1);
assert.equal((await api.authenticate(input)).client.id, "app");
clock.advance(2);
await assert.rejects(api.authenticate(input), InvalidTokenError);
console.log("Expired token rejected");
```

The program prints `Expired token rejected`. The API accepts the token one
millisecond before expiry. Two milliseconds later, the same request fails
with `InvalidTokenError`. The fixture returns its lifetime in seconds, while
`advance()` takes milliseconds.

`createMemoryAuthorizationServer` and `createFakeTenant` pass their `clock` to
every service, grant and server they build. When you build the parts yourself,
give each the same clock, because a part left on the real clock disagrees with
the rest about what has expired. Implement `Clock` from `@udibo/oauth2/clock`
when you need a clock of your own.

## Persistent storage contracts

Use the exported suites against an isolated database or equivalent real store.
They register `describe` and `it` blocks through [Vitest](https://vitest.dev/),
an optional peer dependency of the package, so call them from a Vitest test
file:

```ts
import { runOtpStoreContractTests } from "@udibo/oauth2/testing/contract";
import type { OtpStore } from "@udibo/oauth2/identity";

declare function freshOtpStore(): Promise<OtpStore>;

runOtpStoreContractTests({
  describeName: "Application OTP store",
  makeStore: freshOtpStore,
});
```

Each `makeStore` must provide fresh state. The OTP suite requires a successful
`consume` to retire the pair's older codes, and checks it through
`EmailOtpService`: after two overlapping requests, signing in with the newest
code must leave the older one invalid. Register a store that keeps one code per
`(email, purpose)`, where `create` replaces the pair's code, with
`oneActiveCode: true`. The suite then requires that replacement and skips the
cases that need two codes active at once. A store that keeps several codes and
sets the option fails.

The authorization code and token suites race eight callers on one code through
`revoke`, and on one refresh token through `revoke`, each caller holding its
own copy of the record, and require exactly one `true` from every store. The
device authorization suite does the same for
`revoke` on one device authorization and requires exactly one of eight
concurrent `approve` calls to take effect, racing each once with every caller
holding a copy of the record `getByDeviceCode` returns, once with copies of the
one `getByUserCode` returns, and once alternating the two. It also races
`approve` against `revoke` on one pending authorization and requires that the
claimed authorization stays gone. A read-then-delete store fails these races,
because overlapping requests could each claim the record. Every caller runs in the test's process, so a claim serialized in
process memory (a mutex, an in-memory set of claimed codes) or by a pool of one
connection passes and can still answer `true` twice across app instances: run
the suites against the store with its production pool size, and keep the claim
in the database.

Follow the suite's options for the other interfaces: tokens, authorization
codes, device codes, MFA, rate limits, lockout, token flows, token readers, and
pending login requests
(`AuthRequestStorage`, whose required `take` is raced by eight concurrent
callers; register a store whose `take` cannot be atomic, such as a cookie, with
`atomicTake: false`). Register an `AuthRequestStorage` shared between users with
`clear: "scoped"` when its `clear()` removes only expired records: the suite
then requires `clear()` to leave every in-progress sign-in intact and to remove
an expired record, instead of removing everything. The BFF session suite lives
in `@udibo/oauth2/hono/bff/testing`. It fails a store whose `withRefreshLock`
passes no `RefreshLease`, since a holder that lost an expiring lock could then
overwrite or end a session another instance refreshed. Set
`refreshLockNeverExpires: true` only when no holder can lose the lock while its
refresh runs.

The MFA and lockout suites act on users `user-1` and `user-2` unless you pass
`userId` and `otherUserId`. The token-flow suite issues tokens for `subject`
and `otherSubject` the same way. When your rows reference a users table, pass
the ids of two users that exist. Token hashes are unique to each test, and OTP
record ids are `crypto.randomUUID()` values, unknown ones included, so a unique
hash column or a `uuid` id column accepts them. The MFA suite checks recovery
codes only for a user with an active credential, the only user `MfaService`
issues them to.

`runTokenStoreContractTests` and `runTokenRotationContractTests` build each
rotation family's id with `crypto.randomUUID()`, so a store with a `uuid` family
column runs every family case, and each case sees only its own families. Pass
`makeFamilyId` to either suite for another id format, and `supportedScope` when
the store keeps only scopes from a fixed vocabulary:

```ts
import type { Client } from "@udibo/oauth2/server";
import type {
  ClientService,
  UserService,
} from "@udibo/oauth2/server/authorization";
import {
  type ContractTokenStore,
  runTokenStoreContractTests,
} from "@udibo/oauth2/testing/contract";

interface AppClient extends Client {
  id: string;
}
interface AppUser {
  id: string;
  username: string;
}
declare function freshTokenServices(): Promise<{
  userService: UserService<AppUser>;
  clientService: ClientService<{ client: AppClient; user: AppUser }>;
  tokenService: ContractTokenStore<{ client: AppClient; user: AppUser }>;
}>;
declare function addUser(
  service: UserService<AppUser>,
  user: AppUser,
  password: string,
): Promise<void>;
declare function addClient(
  service: ClientService<{ client: AppClient; user: AppUser }>,
  client: AppClient,
): Promise<void>;

runTokenStoreContractTests<{ client: AppClient; user: AppUser }>({
  makeServices: freshTokenServices,
  addUser,
  addClient,
  supportedScope: "openid",
});
```

The token service implements every capability the grants call:
`ContractTokenStore` is `TokenStore` with
`AuthorizationCodeTokenStore`, `DeviceCodeTokenStore` and
`RefreshTokenStore`.

A custom token policy or token generator has its own suite.
`runTokenPolicyContractTests` checks that a supported scope is granted, that
expiries are in the future and that a refresh family ends no earlier than its
start, and
`runTokenGeneratorContractTests` checks that each token string is fresh, for a
client with a user and one without:

```ts
import type { Client } from "@udibo/oauth2/server";
import type {
  TokenGenerator,
  TokenPolicy,
} from "@udibo/oauth2/server/authorization";
import {
  runTokenGeneratorContractTests,
  runTokenPolicyContractTests,
} from "@udibo/oauth2/testing/contract";

interface AppClient extends Client {
  id: string;
}
interface AppUser {
  id: string;
  username: string;
}
declare const tokenPolicy: TokenPolicy<{ client: AppClient; user: AppUser }>;
declare const tokenGenerator: TokenGenerator<{ client: AppClient; user: AppUser }>;

runTokenPolicyContractTests<{ client: AppClient; user: AppUser }>({
  makePolicy: () => tokenPolicy,
  supportedScope: "openid",
});
runTokenGeneratorContractTests<{ client: AppClient; user: AppUser }>({
  makeGenerator: () => tokenGenerator,
});
```

The identity user suite covers `IdentityUserStore`, separately from the OAuth2
`UserService`. Its fixture supplies your application's valid sign-up
profiles and deterministic lookup keys. Enable `legacyCredentials` when your
store imports password hashes from another system; the rest of the suite always
runs:

```ts
import {
  type IdentityUserStoreContractFixture,
  type ListableSessionServiceContractFixture,
  runIdentityUserStoreContractTests,
  runListableSessionServiceContractTests,
  runRevocableSessionServiceContractTests,
} from "@udibo/oauth2/testing/contract";

interface AppUser {
  id: string;
}
declare function freshUsers(): Promise<
  IdentityUserStoreContractFixture<AppUser>
>;
declare function freshSessions(): Promise<
  ListableSessionServiceContractFixture
>;

runIdentityUserStoreContractTests({
  makeFixture: freshUsers,
  legacyCredentials: true,
});
runRevocableSessionServiceContractTests({ makeFixture: freshSessions });
runListableSessionServiceContractTests({ makeFixture: freshSessions });
```

Supply `unknownUserId` as a valid absent id for your user store. Session
fixtures supply two distinct existing owners (`userId` and `otherUserId`) and
deterministic, valid non-secret ids through `sessionId(sequence)`. This lets
UUID-backed implementations use their real foreign-key owners and id format.
Each fixture is fresh for each test and may provide `dispose()` to close its
connections and delete its records. Supply `setEmail` and `isEmailVerified`
for email verification, and `startSession`, `isSessionLive` and
`failNextReset` for the transactional password reset. Supply
`removeCredential` to also check replacing a missing native credential, and
`setLegacyCredential` with `legacyCredentials`. The suite injects a failure
at the credential step, at the session step and, with `legacyCredentials`, at
the imported-hash step in turn, and requires that no write survives any of them.
Make `failNextReset` throw after the transaction's other writes have run, not
before them, or the check cannot tell an atomic store from one that writes
nothing before failing. These setup helpers manipulate your own store, not
an in-memory substitute for the implementation being verified. The suite checks
all stored credential fields, a read after a lost compare-and-set, and
concurrent replacement winners. Email verification must not mark the current
address verified using a token issued for an earlier address.

The identity session suites exercise `RevocableSessionService` and the optional
`ListableSessionService`; they are separate from the BFF's `SessionStore` suite.
Translate `addSession`'s live, revoked, expired, and idle-timed-out states into
your application's storage and clock policy. `isLive` must observe whether your
application still accepts that session after revocation returns. Listing must
exclude ended and foreign sessions, sort by latest activity, and expose only the
documented display fields. Run both suites for a store with both capabilities.
These tests cover observed concurrency scenarios; they do not prove every
possible database interleaving or validate your application's normalization and
sign-up policy.

Every token service also runs `runTokenRotationContractTests`. It races `rotate` against itself, against
`revokeFamily`, and through the refresh grant against a replay, and fails a
rotation partway. Your store's test build awaits `barriers.afterClaim()` inside
`rotate`, between its claim and its insert, so the suite can hold a rotation at
that point; a store that never reaches the barrier fails every held case. Set
`rotateAwaitsBarrier: false` only when `rotate` never awaits between its claim
and its insert, as in `MemoryTokenStore`. The suite then overlaps whole
calls, which proves nothing about a gap inside `rotate`:

```ts
import type { Client } from "@udibo/oauth2/server";
import type {
  ClientService,
  UserService,
} from "@udibo/oauth2/server/authorization";
import {
  type RotationTokenStore,
  runTokenRotationContractTests,
  type TokenRotationBarriers,
} from "@udibo/oauth2/testing/contract";

interface AppClient extends Client {
  id: string;
}
interface AppUser {
  id: string;
  username: string;
}
declare function freshTokenServices(barriers: TokenRotationBarriers): Promise<{
  userService: UserService<AppUser>;
  clientService: ClientService<{ client: AppClient; user: AppUser }>;
  tokenService: RotationTokenStore<{ client: AppClient; user: AppUser }>;
}>;
declare function addUser(
  service: UserService<AppUser>,
  user: AppUser,
  password: string,
): Promise<void>;
declare function addClient(
  service: ClientService<{ client: AppClient; user: AppUser }>,
  client: AppClient,
): Promise<void>;

runTokenRotationContractTests<{ client: AppClient; user: AppUser }>({
  makeServices: freshTokenServices,
  addUser,
  addClient,
});
```

`runTokenStoreContractTests` checks that `revokeCode(code, client)` revokes
nothing for a client other than the one the code's tokens were issued to, and
that it ends the refresh tokens rotated from the code's tokens while leaving
other families live and keeping those families revoked, so a successor saved
afterwards is not live; `runTokenRotationContractTests` checks the same against
a rotation in flight. It also checks that `revokeCode(code, client,
codeVerifierHash)` revokes nothing for a hash other than the
`codeVerifierHash` the code's tokens were saved with, or for tokens saved
without one, and revokes for the matching hash. Set `revokeCodeChecksClient:
false` or `revokeCodeChecksVerifier: false` only for a store that deliberately
ignores that argument; the suite then registers an ignored case naming the
gap. Pass the same `revokeCodeChecksVerifier: false` to
`runCodeExchangeContractTests`, which still checks that `exchangeCode`'s token
revokes for its own verifier.

Every token service also runs `runCodeExchangeContractTests`. It races `exchangeCode` against itself and,
through the authorization code grant, against a replay of the code, and fails
an exchange partway. The same barrier rule applies: your store's test build
awaits `barriers.afterClaim()` inside `exchangeCode`, between claiming the code
and inserting the token, and only a store that never awaits between them sets
`exchangeAwaitsBarrier: false`, as `MemoryTokenStore` does:

```ts
import type { Client } from "@udibo/oauth2/server";
import type {
  AuthorizationCodeService,
  AuthorizationCodeTokenStore,
  ClientService,
  UserService,
} from "@udibo/oauth2/server/authorization";
import {
  type CodeExchangeBarriers,
  runCodeExchangeContractTests,
} from "@udibo/oauth2/testing/contract";

interface AppClient extends Client {
  id: string;
}
interface AppUser {
  id: string;
  username: string;
}
declare function freshCodeStores(barriers: CodeExchangeBarriers): Promise<{
  userService: UserService<AppUser>;
  clientService: ClientService<{ client: AppClient; user: AppUser }>;
  authorizationCodeService: AuthorizationCodeService<
    { client: AppClient; user: AppUser }>;
  tokenService: AuthorizationCodeTokenStore<{ client: AppClient; user: AppUser }>;
}>;
declare function addUser(
  service: UserService<AppUser>,
  user: AppUser,
  password: string,
): Promise<void>;
declare function addClient(
  service: ClientService<{ client: AppClient; user: AppUser }>,
  client: AppClient,
): Promise<void>;

runCodeExchangeContractTests<{ client: AppClient; user: AppUser }>({
  makeServices: freshCodeStores,
  addUser,
  addClient,
});
```

For a store several workers share through their own database connections,
also pass `openHandle(services)`, which builds the whole service set again on
a new connection to the same database, and `closeHandle(services)`, which
closes it. `runCodeExchangeContractTests`, `runDeviceCodeExchangeContractTests`
and `runTokenRotationContractTests` then check that what one connection saved
survives it closing, and that eight connections claiming one code, device code
or refresh token at once hand it to exactly one. Without `openHandle` each
suite registers an ignored case naming what is not covered.

In addition to the shared contracts, test your adapter's transaction boundaries:

- Two consumers of one OTP/code/refresh token cannot both succeed.
- A refresh completing after logout cannot recreate a revoked session.
- A password upgrade cannot replace a credential changed by a reset.
- A competing token save cannot restore a revoked refresh-token family.
- Records from another application or user cannot satisfy an app-specific
  lookup.

A contract suite checks its scenarios, not every isolation failure your database
can exhibit. Close connections and dispose request bodies so test resource
sanitizers remain enabled.

## Browser verification

Use a real browser for callback cookies, CSRF, and redirect behavior. Start
login and finish it in the same browser; attempt a mismatched callback as a
refusal case. Test production cookie/proxy settings on HTTPS and repeat with
requests reaching different app instances. The
[external-auth example](../../examples/hono/app-with-external-auth/README.md)
and [local provider](run-a-local-identity-provider.md) support this without a
hosted account. To test an app with its own sign-in pages,
[run the full TypeScript example](../quickstart.md#run-the-full-example-from-a-clone).

## Package contributor checks

To change this package itself, follow [CONTRIBUTING.md](../../CONTRIBUTING.md)
for its checks and test suites.
