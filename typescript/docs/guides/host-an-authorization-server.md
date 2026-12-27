# Host authorization for your application

Use this guide when your own app needs to authenticate its users and issue
OAuth2 tokens for its frontend, API, CLI, or other registered application
clients. You provide your users, login pages, and persistent stores; the package
handles authorization requests, PKCE, token exchange, refresh, and revocation.

If you want Udibo to host sign-in, use [the managed-service guide](use-udibo.md)
instead. This guide covers an application's authorization server, not an
identity platform or hosted-service control plane.

If you are choosing between Node.js servers, see
[node-oidc-provider alternatives](https://www.udibo.com/docs/identity/compare/node-oidc-provider-alternatives) or
[@jmondi/oauth2-server alternatives](https://www.udibo.com/docs/identity/compare/jmondi-oauth2-server-alternatives).

Start with the [quickstart](../quickstart.md). The runnable reference is
[Hono with own auth](../../examples/hono/app-with-own-auth/README.md). The
snippets below show how to replace its development configuration with your
application's services. `declare const` marks an implementation your app
supplies.

To test the public metadata first, [check discovery and key rotation in
Node.js](#test-oidc-discovery-and-key-rotation-in-nodejs).
If another issuer signs users in, [test a Node.js OAuth2 client
with PKCE](use-udibo.md#test-server-side-pkce-in-typescript) locally.

## The seams: your entities, your storage

The framework owns the protocol; you own the data. Every server and grant is
generic over your `Client` and `User` types, and all storage flows through
service interfaces you implement against your own database.

Your client entity extends `Client` from `@udibo/oauth2/server` — the
minimum the framework inspects:

```ts
interface Client {
  id: string;
  grants?: string[];
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
}
```

`grants` lists the grant types the client may use (a grant-type request outside
this list is rejected), and `redirectUris` is the allowlist for the
authorization-code flow: entries are matched exactly, unless an entry is a
wildcard pattern (`https://myapp-*.myorg.deno.net/cb`), which needs the
`isPublicSuffix` seam wired or it stays inert. An authorization request may
leave out `redirect_uri` only when the client registers exactly one literal
URI. `postLogoutRedirectUris` is the exact-match allowlist for RP-initiated
logout redirects. Add whatever else your app needs — name, secret hash, owner —
the framework never sees those fields.

Three services back the server:

- **`ClientService<{ client: Client; user: User }>`** — `get(id)`,
  `getAuthenticated(id, secret?)`, and `getUser(client)` (the subject of a
  client-credentials token). For `getUser`, returning `undefined` is the
  conformant default: RFC 6749 §4.4 has no resource owner, so the grant issues a
  token with no user and the client itself is the subject (RFC 9068 §2.2).
  Return a user only when that user is a principal of its own — a
  per-application service account. Returning the human who owns the application
  hands the machine that person's identity, which is the _Client Impersonating
  Resource Owner_ attack of RFC 9700 §4.15. `getAuthenticated` resolves a
  confidential client only with its correct secret, and a public client only
  when the request presents none — a public client that sends a secret it was
  never issued resolves `undefined`, which the server answers with
  `invalid_client`. `runClientServiceContractTests` from
  `@udibo/oauth2/testing/contract` pins all three rules.
- **`TokenStore<{ client: Client; user: User }>`** — token storage and revocation:
  `getToken`, `getRefreshToken`, `save`, `saveRefreshToken`, `revoke`, `getRevokedRefreshToken`,
  `revokeFamily` and `revokeByUser`. `getRevokedRefreshToken` and
  `revokeFamily` drive refresh-token reuse detection (covered below), and
  `revokeByUser(userId)` ends every token issued to a user, refresh-token
  families included, for a password reset or a compromised account. Each grant
  also needs its capability: `AuthorizationCodeTokenStore` (`exchangeCode`,
  `revokeCode`) for the authorization code grant, `DeviceCodeTokenStore`
  (`exchangeDeviceCode`) for the device grant, and `RefreshTokenStore`
  (`rotate`, `hasLiveRefreshToken`, `isWithinReplayGrace`) for refresh tokens.
- **`TokenPolicy<{ client: Client; user: User }>`** — which scope a token gets
  (`acceptedScope`) and when it expires (`accessTokenExpiresAt`,
  `refreshTokenExpiresAt`, `refreshTokenFamilyExpiresAt`).
  `defaultTokenPolicy` accepts the requested scope and applies fixed lifetimes.
  Its options are `accessTokenLifetimeSeconds`, `refreshTokenLifetimeSeconds`
  and `refreshTokenMaxLifetimeSeconds`. Spread the policy and replace a method
  to change one decision.
- **`TokenGenerator<{ client: Client; user: User }>`** — the token strings
  (`generateAccessToken`, `generateRefreshToken`), each given the whole token
  being minted. `opaqueTokenGenerator()` mints random strings, and
  `jwtTokenGenerator({ signingKeys, issuer })` signs JWT access tokens.
- **`AuthorizationCodeService<{ client: Client; user: User }>`** — single-use code
  storage for the authorization-code grant; spread
  `authorizationCodeServiceDefaults()` into it for code generation and expiry.

In-memory implementations of all of these ship in `@udibo/oauth2/testing`
(`MemoryClientService`, `MemoryTokenStore`, `MemoryAuthorizationCodeService`,
`MemoryUserService`) — use them to get running, then swap in DB-backed
implementations and prove them with the contract test runners in
`@udibo/oauth2/testing/contract`.

## Construct the server

`HonoAuthorizationServer` (from `@udibo/oauth2/hono/authorization-server`) takes
the same options as the core `AuthorizationServer` and adds the Hono mounting
helpers. Give it `services`, every service the server's endpoints and its
grants need, plus the `issuer` and any endpoint URLs that differ from the
issuer-derived defaults. A server that must choose them per request passes
`resolve(request)` instead, returning the same fields; give one or the
other, never both. Keep issuer selection in trusted application
configuration.

```ts
import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
import {
  AuthorizationCodeGrant,
  type AuthorizationCodeService,
  type ClientService,
  defaultTokenPolicy,
  opaqueTokenGenerator,
  RefreshTokenGrant,
  type AuthorizationCodeTokenStore,
  type RefreshTokenStore,
} from "@udibo/oauth2/server/authorization";
import type { Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const clientService: ClientService<{ client: AppClient; user: AppUser }>;
declare const tokenService: AuthorizationCodeTokenStore<{ client: AppClient; user: AppUser }> & RefreshTokenStore<{ client: AppClient; user: AppUser }>;
declare const authorizationCodeService: AuthorizationCodeService<
  { client: AppClient; user: AppUser }
>;

const issuer = "https://auth.example.com";
const services = {
  clientService,
  tokenService,
  authorizationCodeService,
  tokenPolicy: defaultTokenPolicy<{ client: AppClient; user: AppUser }>(),
  tokenGenerator: opaqueTokenGenerator<{ client: AppClient; user: AppUser }>(),
};

const authServer = new HonoAuthorizationServer({
  services,
  issuer,
  authorizationEndpoint: `${issuer}/oauth2/authorize`,
  tokenEndpoint: `${issuer}/oauth2/token`,
  revocationEndpoint: `${issuer}/oauth2/revoke`,
  introspectionEndpoint: `${issuer}/oauth2/introspect`,
  grants: {
    authorizationCode: new AuthorizationCodeGrant({ allowRefreshToken: true }),
    refreshToken: new RefreshTokenGrant(),
  },
  scopesSupported: ["openid", "profile", "email", "read", "write"],
});
```

`services` holds every service the server and its grants use; the grants
hold none. Each built-in grant has its own slot in `grants`, and a grant type
outside them goes in `grants.extra`. A request whose services leave out a
service a slotted grant needs fails with a `server_error` naming it. For
machine-to-machine callers, add `clientCredentials: new ClientCredentialsGrant()`.

A grant of your own should call `await request.prepareResponse?.(token)`
after it builds the token and before the store call that saves it. The
server builds the ID token there, so a failure saves nothing; a grant that
skips the call gets its ID token built after the save, when a failure leaves
the token saved but unanswered.

Leave out the server's type arguments, as above: the server takes its client
and user types from `clientService` and its scope type from `tokenService`, and
each grant in a slot takes its types from the server, so neither needs an
annotation. Type every service for the same client, user and scope. The
compiler then checks two things: a slotted grant's services are present,
always returned and typed for those clients and users, failing with an error
that names them; and a `tokenService` or grant service typed looser than
`clientService`, such as `new MemoryTokenStore()` beside a
`MemoryClientService<{ client: AppClient; user: AppUser }>`, fails where it is passed.
Per-tenant services typed for different clients fail too: type them for the
clients' common supertype.

The compiler does not catch everything. A `clientService` typed wider than the
other services widens the whole server to its types; a `tokenPolicy` or
`tokenGenerator` typed for another user compiles; a client service whose
`getUser` does not carry your user type leaves the user type at
`User`; and grants in `grants.extra` are not checked. The server's
per-request check stays the backstop: a request whose services leave out a
service a grant needs fails with `server_error` naming it.

The compile-time check is off entirely when the type arguments are written
out (`new HonoAuthorizationServer<{ client: AppClient; user: AppUser }>(…)`), when `resolve` is
annotated to return `AuthorizationServerContext<{ client: AppClient; user: AppUser }>`, and when the options are built as
`AuthorizationServerOptions<{ client: AppClient; user: AppUser }>` and passed in.
Pass `typeof services` as the fourth type argument to keep it with written-out
type arguments.

### Restrict machine tokens to one resource

Pass a `ResourcePolicy` as `ClientCredentialsGrant`'s `resourceIndicators`
option to opt the client-credentials grant into single-resource issuance from
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html). After authenticating the
client and accepting its scope, the grant validates the form's `resource` as
one absolute URI without a fragment, preserves its spelling, and calls the
policy with the final accepted scope. Only `true` accepts. It calls the policy
with `undefined` when no resource was supplied, so you can require a target
for selected clients or scopes.

```ts
import {
  ClientCredentialsGrant,
  type ClientCredentialsGrantServices,
  type ResourcePolicy,
} from "@udibo/oauth2/server/authorization";
import type { Scope } from "@udibo/oauth2/server";

interface InventoryClient { id: string }
interface ServiceAccount { id: string }
declare const services: ClientCredentialsGrantServices<
  { client: InventoryClient; user: ServiceAccount }
>;
declare function currentResourceAccess(
  clientId: string,
  serviceAccountId: string | undefined,
  resource: string,
  scopes: readonly string[],
): Promise<boolean>;

const resourcePolicy: ResourcePolicy<{ client: InventoryClient; user: ServiceAccount }> = {
  acceptedResource: async (client, user, resource, scope) =>
    resource !== undefined &&
    await currentResourceAccess(client.id, user?.id, resource, [...(scope ?? [])]),
};

const machine = new ClientCredentialsGrant<{ client: InventoryClient; user: ServiceAccount }>({
  resourceIndicators: resourcePolicy,
});
```

`currentResourceAccess` is your policy: check the client's current authority,
resource availability and allowed scopes together. The policy also receives an
optional fifth argument, `{ grantType: "client_credentials" }`, and serves the
authorization code grant too once that grant opts in, as the next section
shows. Accept only the canonical spelling of each resource: the value is
stored and used as `aud` exactly as sent. A resource URI is an
identifier, never a URL the library fetches. A multi-tenant API should use a
resource specific to the destination tenant, for example
`https://api.example.com/workspaces/one`. Multiple values, even equal repeats,
and malformed values are refused with `invalid_target`. Without
`resourceIndicators`, `resource` remains an ignored extension; such issuance
does not claim a resource binding. The token endpoint still accepts only form-encoded
requests.

The token store must persist `Token.resource` exactly and restore it on every
read. The grant checks the saved result, and the token-store contract suite's
`supportedResource` option checks the actual save/lookup round trip. The
generator receives the bound target as the request's `resource`, and
`jwtTokenGenerator` uses it as `aud` ahead of the configured default audience. Introspection emits the persisted target as `aud`, ahead of
extension claims. An opaque-token API must compare the stored resource; a JWT
API must validate issuer and audience. Both still enforce current grants and
scope: binding a token does not itself authorize a resource.

The client-credentials grant issues no refresh token. To bind the tokens a user
authorizes, opt the authorization code and refresh grants in as described next.
Multiple-resource issuance, the device authorization grant and the password
grant are outside this feature.

RFC 6749 §4.4 limits that grant to confidential clients, so it refuses any
request that presents no client secret with `401 invalid_client` — a public
client, or a confidential client that left its secret out. Register each machine
client with a secret and have it send that secret with HTTP Basic or as
`client_secret` in the body, not both.

### Bind user tokens to one resource

Clients that follow RFC 8707, such as Model Context Protocol clients, send
`resource` on both the authorization request and the token request. Construct
the `AuthorizationCodeGrant` with a `ResourcePolicy` as `resourceIndicators`,
and the `RefreshTokenGrant` with `resourceIndicators: true`, to bind the tokens
from that flow to one resource. The refresh grant takes no policy: it carries
the binding the code grant decided.

One policy object can serve every grant. Passed to `ClientCredentialsGrant`
too, it is called there with no interaction and with whatever user
`clientService.getUser(client)` resolves. Its fifth argument, `{ grantType }`,
is `"authorization_code"` at the
authorization endpoint and `"client_credentials"` at the token endpoint, so
the policy can treat machine issuance and user issuance differently. Always
check `client` too: a policy that looks only at `user` lets a machine client
whose `getUser` resolves a person mint a token for any resource that person
may use.

```ts
import {
  AuthorizationCodeGrant,
  RefreshTokenGrant,
  type AuthorizationCodeService,
  type ClientService,
  type AuthorizationCodeTokenStore,
  defaultTokenPolicy,
  opaqueTokenGenerator,
  type RefreshTokenStore,
  type ResourcePolicy,
} from "@udibo/oauth2/server/authorization";

interface McpClient { id: string; grants?: string[]; redirectUris?: string[] }
interface Person { id: string }
declare const clientService: ClientService<{ client: McpClient; user: Person }>;
declare const tokenService: AuthorizationCodeTokenStore<{ client: McpClient; user: Person }> & RefreshTokenStore<{ client: McpClient; user: Person }>;
declare const authorizationCodeService: AuthorizationCodeService<
  { client: McpClient; user: Person }
>;
declare function personMayUse(
  personId: string,
  resource: string,
  scopes: readonly string[],
): Promise<boolean>;
declare function machineMayUse(
  clientId: string,
  resource: string,
  scopes: readonly string[],
): Promise<boolean>;

const resourcesByClient = new Map<string, readonly string[]>([
  ["mcp-desktop", ["https://mcp.example.com/mcp"]],
  ["inventory-worker", ["https://api.example.com/inventory"]],
]);

const resourcePolicy: ResourcePolicy<{ client: McpClient; user: Person }> = {
  async acceptedResource(client, user, resource, scope, context) {
    if (resource === undefined) return true;
    if (!resourcesByClient.get(client.id)?.includes(resource)) return false;
    const scopes = [...(scope ?? [])];
    switch (context.grantType) {
      case "authorization_code":
        return user !== undefined && await personMayUse(user.id, resource, scopes);
      case "client_credentials":
        return await machineMayUse(client.id, resource, scopes);
      default:
        return false;
    }
  },
};

const services = {
  clientService,
  tokenService,
  tokenPolicy: defaultTokenPolicy<{ client: McpClient; user: Person }>(),
  tokenGenerator: opaqueTokenGenerator<{ client: McpClient; user: Person }>(),
  authorizationCodeService,
};
const grants = {
  authorizationCode: new AuthorizationCodeGrant<{ client: McpClient; user: Person }>({
    resourceIndicators: resourcePolicy,
  }),
  refreshToken: new RefreshTokenGrant<{ client: McpClient; user: Person }>({
    resourceIndicators: true,
  }),
};
```

Returning `true` for `undefined` allows unbound tokens; return `false` there
to require a resource for selected clients or grants.

The binding is decided once and then carried, and every comparison is an exact
string comparison: `https://mcp.example.com/mcp`,
`https://mcp.example.com/mcp/` and `https://MCP.example.com/mcp` are three
different resources. The library does not normalize, and the policy cannot
either: it only answers yes or no, and the spelling the client sent is what is
stored and what becomes the token's `aud`. Accept only the canonical spelling
of each resource, as the exact allow-list above does, so a differently cased or
otherwise variant spelling is refused with `invalid_target`. Accepting a
variant would mint a token whose `aud` a resource server expecting the
canonical value rejects.

1. **Authorization request.** The endpoint reads zero or one `resource` with the
   same rules as the client-credentials grant: one absolute URI without a
   fragment, kept exactly as spelled. After sign-in and consent it calls
   `acceptedResource(client, user, resource, scope, { grantType:
   "authorization_code" })` with the signed-in user and the consented scope,
   including when no resource was named, and also under `prompt=none`. Only `true`
   accepts. A malformed or repeated value, or a refusal, is `invalid_target`,
   redirected to the client like other authorization errors once its client
   and `redirect_uri` are verified, and answered directly otherwise. The
   accepted value is stored with the code.
   `authenticateUser` and `handleConsent` receive the named resource as
   `authentication.resource`, exactly as spelled: show it on the consent
   screen. It is the syntactically valid resource the client asked for, not
   yet accepted by `acceptedResource`, which runs after consent; do not record
   consent for it as granted until a code is actually issued. If you remember consent by returning `authorizedScope` from
   `authenticateUser`, which skips `handleConsent` (and lets `prompt=none`
   succeed), key what you remember by resource where access differs between
   resources, or a remembered consent for one resource silently covers
   another the policy accepts.
2. **Token request.** `resource` may be omitted or repeat the stored value
   exactly. Anything else is `invalid_target`, and the code is consumed just as
   when its `code_verifier` or `redirect_uri` does not match. The access token
   and refresh token are bound to the stored resource. A code issued without a
   resource yields unbound tokens, and naming a resource for it is
   `invalid_target`: a resource can only be chosen at the authorization step.
3. **Refresh.** For a bound refresh token, `resource` may be omitted or repeat
   the binding exactly, and the successor access and refresh tokens keep it.
   For an unbound token, any `resource` is `invalid_target`, so refresh never
   adds a binding. A refused request is answered before rotation, so the
   presented refresh token stays live and no reuse detection runs. Scope may
   still narrow as usual.

RFC 8707 lets a server issue a refresh token for several resources and narrow
each refresh to any of them. This single-resource rule deliberately does not:
a grant carries at most one resource for its whole life. Authorize again to
use a different resource. The policy is consulted only at the authorization
step; to withdraw a person's access to a resource, revoke their tokens.

Your stores must keep the binding:

- The authorization code store persists `AuthorizationCode.resource` and
  returns it unchanged from `get`. The grant reads each bound code back after
  saving it and, when the value is missing or different, revokes the code and
  fails with `server_error` instead of redirecting with it.
  `runAuthorizationCodeServiceContractTests` checks the round trip when you
  pass `supportedResource`.
- The token store persists `Token.resource` on access and refresh tokens,
  including through `exchangeCode`, `rotate` and revoked records. The grants
  read each bound token back through `getToken` and `getRefreshToken` and,
  when the binding is missing or differs, revoke the token and fail with
  `server_error`. A token the read-back no longer finds, as when the grant
  was revoked between the save and the read, fails with `invalid_grant`
  instead. Pass `supportedRefreshResource` to
  `runTokenStoreContractTests` to check refresh tokens, rotation and
  revoked records, and `supportedResource` to `runCodeExchangeContractTests`
  to check `exchangeCode`: a store that drops the field on a later read
  passes the grants' issuance checks but unbinds the next exchange or
  refresh.
- Leave `resourceIndicators` off the `RefreshTokenGrant` and a bound refresh
  token is refused with `invalid_target`, never refreshed without its binding.

`jwtTokenGenerator` puts the bound resource in `aud` in place of
its configured `audience`, for every token the code and refresh grants issue,
and introspection reports it as `aud` for access and refresh tokens alike. The
id_token's `aud` remains the client. Tokens from a code issued without a
resource keep the configured audience.

Any endpoint you omit defaults to `${issuer}${path}` (e.g. `${issuer}/token`),
so a server whose endpoints sit at the issuer root needs only `issuer`. The
explicit URLs above exist because this guide mounts everything under `/oauth2`.

### Exchange tokens for a downstream API

`TokenExchangeGrant` implements RFC 8693 token exchange for a service that
receives a user's token and calls another API for that user, such as an MCP
server calling your product API. The service authenticates as its own client
and trades the token it received (the subject token) for one that names it as
the actor:

- The new token's `sub` stays the user, its `client_id` is the exchanging
  client, and its `act` claim names the actor: the subject of an
  `actor_token` issued to that client, or the client itself. An `act` already
  on the subject token is nested inside the new one, up to `maxActorDepth`
  levels (default 4).
- Its scope is the requested scope, which the subject token (and the actor
  token, when sent) must already hold, or the subject's scope when none is
  requested. The token policy's `acceptedScope` may narrow it, never widen it.
- It expires no later than the subject token, and a token service that backs
  the grant ends it when the subject token is revoked.
- `resource` or `audience` names the target, checked by the `ResourcePolicy`
  passed as the grant's `resourceIndicators` option, with
  `{ grantType: "urn:ietf:params:oauth:grant-type:token-exchange" }`; without
  either, the subject token's resource binding carries over.
- The subject token must belong to a user, and an actor token must not
  itself come from token exchange.
- A subject token's `may_act` claim limits who may act. For a signed subject,
  configure `signingKeys` with the same provider as `jwtTokenGenerator`.
  The grant checks the signature and [requires expiry by default](../../../docs/upgrades/signed-subjects.md)
  even if the store also returns claims. Both stored and signed `may_act`
  restrictions apply. Add your own rule with `mayAct`. A token
  that carries no new `act` is issued only when the `impersonation` hook
  returns `true`.
- `onExchange` receives every outcome, issued or refused, for your audit log.

```ts
import type { Client } from "@udibo/oauth2/server";
import {
  type ClientService,
  type SigningKeyProvider,
  type TokenStore,
  TokenExchangeGrant,
  type TokenGenerator,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";

interface User { id: string }
declare const signingKeys: SigningKeyProvider;
declare const clientService: ClientService<{ client: Client; user: User }>;
declare const tokenService: TokenStore<{ client: Client; user: User }>;
declare const tokenPolicy: TokenPolicy<{ client: Client; user: User }>;
declare const tokenGenerator: TokenGenerator<{ client: Client; user: User }>;

const tokenExchange = new TokenExchangeGrant<{ client: Client; user: User }>({
  issuer: "https://auth.example.com",
  signingKeys,
  onExchange: (event) => {
    console.info("token exchange", event.outcome, event.actor);
  },
});

const grants = { tokenExchange };
const services = { clientService, tokenService, tokenPolicy, tokenGenerator };
```

A client uses the grant only when its `grants` lists the grant type, and only
confidential clients may use it unless `allowPublicClient` admits one. The
token service must persist `Token.actor` and `Token.exchangedFrom` and treat a
token as revoked once the token it was exchanged from is revoked;
`runTokenExchangeContractTests` from `@udibo/oauth2/testing/contract` checks
both. `jwtTokenGenerator` emits `act` when the grant passes it,
introspection responses report it, and a resource server exposes the chain as
`actor` on the authenticated context, read by `JwksTokenReader` and
`IntrospectionTokenReader` alike.

### Bind tokens to a client key with DPoP

DPoP (RFC 9449) binds a token to a key the client holds, so a copy of the
token is useless without the private key. Pass the `dpop` option and the token
endpoint accepts a `DPoP` proof header on every grant:

```ts
import {
  type Client,
  MemoryDpopReplayStore,
} from "@udibo/oauth2/server";
import {
  AuthorizationServer,
  type ClientService,
  ClientCredentialsGrant,
  type TokenStore,
  type TokenGenerator,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";

interface User { id: string }
declare const clientService: ClientService<{ client: Client; user: User }>;
declare const tokenService: TokenStore<{ client: Client; user: User }>;
declare const tokenPolicy: TokenPolicy<{ client: Client; user: User }>;
declare const tokenGenerator: TokenGenerator<{ client: Client; user: User }>;

const server = new AuthorizationServer({
  services: { clientService, tokenService, tokenPolicy, tokenGenerator },
  issuer: "https://auth.example.com",
  grants: {
    clientCredentials: new ClientCredentialsGrant(),
  },
  dpop: { replayStore: new MemoryDpopReplayStore() },
});
```

To bind an authorization code to a key, send `dpop_jkt` once alongside
PKCE at `/authorize`. Use the unpadded base64url SHA-256 JWK thumbprint
of the public key (RFC 9449 §10). With `dpop` enabled, malformed or repeated
values give `invalid_request`. Redeem the code with a proof signed by the
same key. A different key or missing proof gives `invalid_grant`. Sending
`dpop_jkt` to the token endpoint has no effect. Keep using PKCE.

Persist `AuthorizationCode.dpopJkt` in your code store and return it from
both `save` and `get`. The grant reads the code back before redirecting and
refuses issuance if the binding was lost. Set `supportsDpopJkt: true` in
`runAuthorizationCodeServiceContractTests` to check your store.

A request with a valid proof gets tokens bound to the proof key: the response's
`token_type` is `DPoP`, the token's `confirmation` holds the key's thumbprint,
signed access tokens carry it as `cnf.jkt` and introspection reports it. A
request without a proof for an unbound grant gets a bearer token, unless the client's
registration sets `dpopBoundAccessTokens: true`, which refuses it with
`invalid_dpop_proof`. A public client's bound refresh token works only with a
proof from the same key; a confidential client may refresh without one or with
a new key. A bound subject or actor token can be exchanged only with a proof
from its key.

Proofs are ES256 only and their `htu` must name the context's token endpoint
URL, never the request's `Host`. The token service must persist
`Token.confirmation`: the token endpoint reads each bound token back and
refuses and revokes one whose stored copy lost it.
`runDpopTokenStorageContractTests` checks a token service, and
`runDpopReplayStoreContractTests` checks a shared `DpopReplayStore`, which a
deployment with several instances needs because `MemoryDpopReplayStore` is
per process. Set `nonce` to require server-provided nonces; a proof without a
current one is answered with `use_dpop_nonce` and a `DPoP-Nonce` header.

## Mount the endpoints

`routes()` returns a Hono app with every standard endpoint at its conventional
path: `POST /token`, `/authorize` (GET and POST), `POST /revoke`, `POST /introspect`,
`POST /device_authorization`, `GET /.well-known/oauth-authorization-server`,
`GET /.well-known/openid-configuration`, `GET /jwks`, `/userinfo` (GET and
POST), and `/end_session` (GET and POST). OIDC discovery, JWKS, and UserInfo go
live when OIDC issuance is configured; `/end_session` goes live when the
`endSession` option is configured.

For RP-initiated logout, compare a verified `subject` with the active session
before ending it. If they name different people, return
`{ refused: true, fallback: "/sign-in" }` from `endSession`. The server then
ignores the relying party's redirect and any session-clearing headers, sending
the browser to your fallback instead. Without a fallback it answers 204.

The one thing `routes()` cannot decide for you is who the user is. The authorize
endpoint asks your `authenticateUser` callback, which receives the Hono
`Context` and returns one of three things: `{ user }` when a session exists, a
`Response` (typically a redirect to your login page) to short-circuit the flow,
or `null` for an explicit denial:

```ts
import { Hono } from "hono";
import type { Context } from "hono";
import type { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
import type { UserService } from "@udibo/oauth2/server/authorization";
import type { Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const authServer: HonoAuthorizationServer<{ client: AppClient; user: AppUser }>;
declare const userService: UserService<AppUser>;
declare function readSessionUserId(c: Context): string | undefined;

const app = new Hono();

app.route(
  "/oauth2",
  authServer.routes({
    authenticateUser: async (c) => {
      const userId = readSessionUserId(c);
      if (!userId) {
        const url = new URL(c.req.url);
        const returnTo = encodeURIComponent(`${url.pathname}${url.search}`);
        return c.redirect(`/login?return_to=${returnTo}`);
      }
      const user = await userService.get(userId);
      if (!user) {
        return c.redirect("/login");
      }
      return { user };
    },
  }),
);
```

The login redirect carries the full authorize URL as `return_to`, so after your
login form authenticates the user it sends the browser back to
`/oauth2/authorize` with the original query intact and the flow resumes. Reserve
`null` for "the user said no" — it redirects to the client's `redirect_uri` with
`error=access_denied`.

The callback's second argument carries what the server has already validated:
the `client`, the `requestedScope` and the `redirectUri` the response will go
to, next to the request's `prompt`, `max_age` and `acr_values`. A sign-in page
that names the client takes it from there, not from its own parse of the
query string. The server refuses a repeated `response_type`, `client_id`,
`redirect_uri`, `state`, `scope`, `code_challenge`, `code_challenge_method` or
`nonce` with `400 invalid_request` (RFC 6749 §3.1), counting each name as
`URLSearchParams` decodes it, but a framework's query parser can still read a
crafted query differently and show the user one client while the code goes to
another.
`requestedScope` is only what the client asked for, and the code may be issued
for a different scope: your token policy's `acceptedScope` can replace it with
any scope it returns, a consent handler can return another, and a request that
names no scope can be granted whatever default `acceptedScope` supplies. Show
the user the scope being granted from `handleConsent`, which receives the scope
after `acceptedScope`, rather than presenting `requestedScope` as the grant.

A `resolve` callback sees `request.url`. Treat that URL as caller-supplied. Its authority
comes from the `Host` header, or from the request target itself when a client
sends an absolute-form one (`GET http://other.example/… HTTP/1.1`). Its scheme
is whatever your adapter or proxy configuration says: the socket's under
`@hono/node-server`, `req.protocol` under Express, or the one an absolute-form
target names. Take the public origin, scheme included, from trusted
configuration, and check the host against a list you trust before keying
anything on it.

The Hono adapters answer `400 invalid_request`, before `resolve` runs, when the
URL names another host than the `Host` header or a host name ending in `.`,
and, under `@hono/node-server`,
when an absolute-form target arrives with no `Host` header, as HTTP/1.0
allows. They compare the host and port, never the scheme. A request your own
code builds, such as `app.request("/path")`, carries no `Host` header and is
not refused. The check for a missing `Host` reads the raw target from the `env`
`@hono/node-server` passes to your fetch handler, so pass that `env` on:
`serve({ fetch: app.fetch })`, or `(req, env) => app.fetch(req, env)` in a
wrapper. A wrapper that drops it, such as `(req) => app.fetch(req)`, turns that
check off.

A middleware that rebuilds the request with your public URL, for example from
an `X-Forwarded-Host` your proxy sets, must set `Host` on the rebuilt request
to the same host, or the adapter refuses it:

```ts
import { Hono } from "hono";

const trustedHosts = new Set(["auth.example.com"]);
const app = new Hono();
app.use(async (c, next) => {
  const forwardedHost = c.req.header("x-forwarded-host");
  if (forwardedHost && trustedHosts.has(forwardedHost)) {
    const { pathname, search } = new URL(c.req.url);
    const publicUrl = new URL(pathname + search, `https://${forwardedHost}`);
    const { method, headers, body } = c.req.raw;
    const init: RequestInit & { duplex: "half" } = {
      method,
      headers,
      body,
      duplex: "half",
    };
    c.req.raw = new Request(publicUrl, init);
    c.req.raw.headers.set("host", publicUrl.host);
  }
  await next();
});
```

Trust `X-Forwarded-Host` only when your proxy overwrites it on every request.

The well-known documents are registered relative to the mount, so the layout
above serves discovery at `/oauth2/.well-known/oauth-authorization-server`.
Mount `routes()` at the root, or mount the individual handler factories
(`tokenHandler()`, `authorizeHandler()`, `metadataHandler()`, …) at custom
paths, if you want discovery at the origin-root well-known location.

With this much mounted, the authorization-code + PKCE flow works end to end: a
client sends the user to `GET /oauth2/authorize` with `response_type=code`,
`client_id`, `redirect_uri`, `state`, `scope`, and a S256 `code_challenge`; your
login authenticates them; the browser returns to the client's `redirect_uri`
with a single-use `code`; and the client exchanges it at `POST /oauth2/token`
with its `code_verifier`.

### Mount the endpoints on Express

`ExpressAuthorizationServer` (from `@udibo/oauth2/express/authorization-server`)
takes the same options as `HonoAuthorizationServer`. Its `routes()` returns one
middleware serving the same paths, and its callbacks receive the Express `req`
and `res` in place of the Hono `Context`, so they can read the session your app
already keeps:

```ts
import express from "express";
import { ExpressAuthorizationServer } from "@udibo/oauth2/express/authorization-server";
import type { AuthorizationServerOptions } from "@udibo/oauth2/server/authorization";
import type { Scope, Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const options: AuthorizationServerOptions<{ client: AppClient; user: AppUser }>;
declare function readSessionUser(req: express.Request): AppUser | undefined;

const authServer = new ExpressAuthorizationServer<{ client: AppClient; user: AppUser }>(options);
const app = express();

app.use(
  "/oauth2",
  authServer.routes({
    authenticateUser: async (req: express.Request) => {
      const user = readSessionUser(req);
      if (user) return { user };
      const returnTo = encodeURIComponent(req.originalUrl);
      return new Response(null, {
        status: 302,
        headers: { location: `/login?return_to=${returnTo}` },
      });
    },
  }),
);

app.use(express.urlencoded({ extended: false }));
```

Mount `routes()`, or any individual handler, before your body parsers. The
endpoints read the raw form themselves: they enforce `maxBodyBytes` as the body
streams in, refuse a repeated parameter, and refuse a body that is not
form-encoded. A body parser that ran first would hide all three, so a handler
that finds the body already consumed passes an error to `next` instead.

The callbacks return a web `Response` rather than writing to `res`. A relative
login redirect needs the `Response` constructor shown above, since
`Response.redirect` requires an absolute URL. Annotate the callback's `req` to
type it as your app's request; the handlers accept the request and response of
Express 4 or 5 without depending on `express` themselves.

The request URL the core and your `resolve` see is built from the `Host` header
and `req.originalUrl`. Under `trust proxy`, only an exact
`X-Forwarded-Proto: https` switches it to `https`; any other value leaves it
`http`. A host name ending in `.` is answered with a 400 `invalid_request`
before `resolve` runs, or passed to `next` with `throwOnError`. The adapter
passes an error to `next`, rather than guess, for a missing
or repeated `Host`, a `Host` carrying anything beyond a host and port, a request target that
resolves to another host or carries a backslash or a `.` or `..` segment, and a `req.hostname` that differs from `Host` — as
Express reports when `trust proxy` reads an `X-Forwarded-Host`. Behind a proxy,
forward the original `Host` header. The URL keeps the request's percent-encoding while
Express decodes route params, so a `resolve` that keys on a path segment should
decode it the same way.

`authenticateUser` receives the validated `client`, `requestedScope` and
`redirectUri` as fields of its third argument. Build anything you show the user
from those, never from `req.query`: both Express 4 and 5 stop parsing the query
at 1000 parameters and turn a repeated parameter into an array, and Express 4's
default parser also reads `client_id[]=` as `client_id`, so a crafted query can
make `req.query` name one client and scope while the code is issued for
another. Use `handleConsent`, which receives the same validated client and
scope, for a consent page.

## Security defaults

These protections are on by default, deliberately stricter than RFC 6749:

- **`state` is required** at the authorize endpoint. Requests without it are
  rejected with `invalid_request` rather than degrading CSRF protection to
  optional.
- **The authorize redirects are never stored.** The redirect that carries the
  `code`, and the one that carries an error, are sent with
  `Cache-Control: no-store`, which replaces a caching header earlier
  middleware set on the Express response.
- **A request authenticates its client by exactly one method.** The token,
  revocation, introspection and device authorization endpoints refuse a request
  that combines HTTP Basic with a body `client_secret` or `client_assertion`, or
  a body `client_secret` with a `client_assertion`, with `400 invalid_request`
  (RFC 6749 §2.3: a client MUST NOT use more than one authentication method in
  each request). A body `client_id` next to Basic credentials is allowed only
  when it names the same client. An `Authorization` header that uses the Basic
  scheme is the method the client chose, so a malformed one is answered with
  `401 invalid_client` even when the body names a client.
- **`401` means the client failed to authenticate, and nothing else.** A client
  that authenticated but is not registered for the grant it asked for gets
  `400 unauthorized_client`, and one that presents an authorization code or a
  refresh token issued to another client gets `400 invalid_grant`
  (RFC 6749 §5.2), so neither is told its own credentials are wrong. A device
  code the user denied is `400 access_denied` (RFC 8628 §3.5). Another
  client's refresh token stays live; another client's unspent code is consumed,
  like any failed exchange. An OAuth2 error your own service throws keeps the
  status it was constructed with.
- **`tokenPolicy.acceptedScope` decides the scope of every user token.** The
  authorization endpoint and the password and device grants call it for the
  user the token is for, and the client-credentials grant for the client alone.
  The device grant calls it when the device redeems an approved code, for the
  user who approved it and the scope stored by `approve`. A refusal answers
  `400 invalid_scope` and spends the device code; a narrower scope is the one
  the device receives. The device never receives more than the user approved:
  a returned scope outside the stored one, or any scope when the approval named
  none, also answers `400 invalid_scope` and spends the code. If your policy
  adds default scopes, show and store them on the verification page before the
  user approves.
- **PKCE is required** for the authorization-code grant, for all clients
  including confidential ones, matching OAuth 2.1. The only challenge method
  registered by default is `S256`. Set `requirePKCE: false` on the
  `AuthorizationCodeGrant` only if you must support a legacy confidential client
  that cannot send a challenge. It must request and receive `openid`, send
  a fresh `nonce`, authenticate at redemption and check the nonce in the
  verified ID token before using the tokens.
  Public clients always need PKCE. By default, `/authorize` refuses a request with no
  `code_challenge` before it calls `authenticateUser`, so nobody signs in only
  to be sent back with `invalid_request`.
- **An omitted `code_challenge_method` means `S256`.** RFC 7636 §4.3 defaults
  it to `plain`; this server deliberately follows OAuth 2.1 and the OAuth
  security BCP instead. A challenge sent without a method is verified as the
  SHA-256 of the verifier, so a client that sends its verifier as the challenge
  and omits the method fails the token exchange with `invalid_grant`.
- **The challenge's format is enforced too.** For `S256` and `plain` — the two
  methods the IANA PKCE registry defines and whose output shape RFC 7636 §4.2
  fixes — `/authorize` rejects a `code_challenge` that is not 43–128 characters
  of `[A-Z] / [a-z] / [0-9] / - / . / _ / ~`, with `invalid_request`. The check
  runs after the method check, so an unsupported method still reports
  `unsupported code_challenge_method`. A method **you** register in
  `challengeMethods` is deliberately left alone: its challenge shape is yours to
  define. `validateCodeChallenge` is exported from
  `@udibo/oauth2/server/authorization` if you mint codes by calling the grant
  directly and want the same check.
- **Request bodies are capped at 64 KiB.** The token, revocation, introspection,
  device authorization and end-session endpoints read their form body before the
  caller is authenticated, so each read stops once it passes `maxBodyBytes` (an
  `AuthorizationServer` option, default `65536`). Bytes are counted as they
  arrive, so a chunked body or an understated `Content-Length` does not get past
  the cap. An oversized body is refused with `413` and `invalid_request` before
  `resolve` runs. The largest legitimate field is a JWT of a few KiB, so raise
  the cap only if your clients send larger bodies.

`AuthorizationCodeGrant` takes four options worth setting deliberately:

| Option                        | Default    | What it does                                                                                                      |
| ----------------------------- | ---------- | ----------------------------------------------------------------------------------------------------------------- |
| `allowRefreshToken`           | `true`     | Whether a code exchange also issues a refresh token                                                               |
| `requirePKCE`                 | `true`     | Rejects an authorize request with no `code_challenge`, and a token request with no `code_verifier`                |
| `challengeMethods`            | `{ S256 }` | The PKCE methods this grant accepts. What you register here is what `code_challenge_methods_supported` advertises |
| `requireClientAuthentication` | `true`     | Whether a client presenting a `code_verifier` must **also** present its `client_secret`                           |

**Confidential clients authenticate alongside PKCE by default.** A valid
`code_verifier` does not replace the registered client secret. Public clients
have no secret and continue to use PKCE. The explicit
`requireClientAuthentication: false` option is only for legacy integrations.

Authorization-code replay is also handled: exchanging a code twice revokes every
token the first exchange issued (RFC 6819 §4.4.1.1), via your token service's
`revokeCode(code, client, codeVerifierHash)`. That includes every refresh token
rotated from them: once the checks below pass, `revokeCode` revokes each live
member of their rotation families. Two exchanges racing each other count too:
the one that loses the claim revokes what the winner issued.

The replay has to prove it could have redeemed the code:

- `client` is the client that presented the code. Revoke only when it is the
  client the tokens were issued to: a different confidential client could never
  have redeemed the code, so its replay only lets it end someone else's session.
- A client that authenticated with its `client_secret` has proved that much. The
  grant passes no `codeVerifierHash` for it, and the client check suffices.
- A public client, or any client under `requireClientAuthentication: false`, is
  named by `client_id` alone, which anyone holding its spent code can send. Its
  replay revokes only when it presents the `code_verifier` that redeemed the
  code: the grant passes the verifier's SHA-256 hex digest as
  `codeVerifierHash`, and `revokeCode` compares it with the
  `Token.codeVerifierHash` the grant set on the tokens it issued. Without a
  verifier the grant does not call `revokeCode` for that replay. An
  unauthenticated client always needs PKCE to redeem a code.

Persist `codeVerifierHash` with the code in `save` and `exchangeCode`. When
`revokeCode` revoked something, the grant calls your `onCodeReuse` hook with the
SHA-256 hex digest of the code and the presenting client, so the replay lands in
your audit log:

```ts
import {
  AuthorizationCodeGrant,
  type AuthorizationCodeService,
  type ClientService,
  type AuthorizationCodeTokenStore,
  type TokenGenerator,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";
import type { Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const clientService: ClientService<{ client: AppClient; user: AppUser }>;
declare const tokenService: AuthorizationCodeTokenStore<{ client: AppClient; user: AppUser }>;
declare const tokenPolicy: TokenPolicy<{ client: AppClient; user: AppUser }>;
declare const tokenGenerator: TokenGenerator<{ client: AppClient; user: AppUser }>;
declare const authorizationCodeService: AuthorizationCodeService<
  { client: AppClient; user: AppUser }
>;
declare const auditLog: {
  record(entry: Record<string, unknown>): Promise<void>;
};

const codeGrant = new AuthorizationCodeGrant<{ client: AppClient; user: AppUser }>({
  onCodeReuse: async (event) => {
    await auditLog.record({
      type: "authorization_code_reuse_detected",
      codeHash: event.codeHash,
      clientId: event.client.id,
    });
  },
});
```

Implement `exchangeCode(code, authorizationCode, token)` on your token
service so the grant claims the presented `code` and saves its token as one
step, as a database transaction does. Key both on `code`, not on
`authorizationCode.code`. It resolves `{ kind: "exchanged", token }`,
`{ kind: "claimed" }` with nothing saved when the code was already claimed or
never stored, or `{ kind: "refused", error }` with nothing saved when the store
will not issue the token; the grant then spends the code and answers with
`error`, which must have a status below 500. Throw only when the store
fails, leaving the code claimable. One rule settles the store's error: an
OAuth2 error below 500, thrown or refused, spends the code; anything else is a
failure, answered with the thrown OAuth2 error or `server_error`.
[`spec/exchange.yaml`](https://github.com/udibo/oauth2/blob/main/spec/exchange.yaml)
lists what the grant does for each outcome. `exchangeDeviceCode(deviceCode,
authorization, token)` works the same way for the device grant. Make
`revokeCode` see the token, with its `codeVerifierHash`, from the moment the
code's claim is visible; committing both together does that.
`runCodeExchangeContractTests` checks it (see
[testing](testing.md#persistent-storage-contracts)). `MemoryTokenStore`
implements it when you pass it the `authorizationCodeService` the grant uses,
and throws `ServerError` from `exchangeCode` without one.

See [Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md) for the full list of deliberate
deviations.

## Consent: optional by design

`handleConsent` is optional. **With no handler, the framework treats the request
as consented** and grants the accepted scope — the right behavior for a server
whose clients are all first-party. Configure a handler only when untrusted
third-party clients need a prompt (or a denial):

```ts
import type { Context, Hono } from "hono";
import type {
  HonoAuthenticateUserFn,
  HonoAuthorizationServer,
} from "@udibo/oauth2/hono/authorization-server";
import type { Scope, Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const app: Hono;
declare const authServer: HonoAuthorizationServer<{ client: AppClient; user: AppUser }>;
declare const authenticateUser: HonoAuthenticateUserFn<{ client: Client; user: AppUser }>;
declare function takePendingConsent(
  c: Context,
  user: unknown,
  client: AppClient,
  requestedScope: Scope | undefined,
): Promise<"deny" | "approve" | undefined>;
declare function renderConsentPage(
  c: Context,
  client: AppClient,
  requestedScope: Scope | undefined,
): Response;

app.route(
  "/oauth2",
  authServer.routes({
    authenticateUser,
    handleConsent: async (c, client, requestedScope, user) => {
      const decision = await takePendingConsent(
        c,
        user,
        client,
        requestedScope,
      );
      if (decision === undefined) {
        return renderConsentPage(c, client, requestedScope);
      }
      if (decision === "deny") {
        return { approved: false };
      }
      return { approved: true };
    },
  }),
);
```

The handler returns `{ approved: true, scope? }` (optionally narrowing the grant
per RFC 6749 §3.3), `{ approved: false }` (redirects to the client with
`error=access_denied`), or a `Response` rendering your consent page. The page
flow is two visits to `/oauth2/authorize`: on the first, the handler finds no
recorded decision and returns the consent page; the page POSTs to your own
`/consent` route, which records the decision server-side — one-time, bound to
the user, client, and scope — and redirects back; on the second visit the
handler consumes that record. Never carry the decision in the authorize URL's
query parameters: the client builds that URL, so any client could append an
approval and skip the prompt. The full pattern lives in
[`examples/hono/app-with-own-auth/routes/consent.ts`](https://github.com/udibo/oauth2/blob/main/typescript/examples/hono/app-with-own-auth/routes/consent.ts).

Users who should not be able to grant everything they're asked for are handled
here too: intersect the requested scope with what the user may grant and return
it as the narrowed `scope`.

The handler runs whenever the request asks for more than the `authorizedScope`
your `authenticateUser` returned for this client. A request that names no
`scope` still reaches it when `authenticateUser` returns no `authorizedScope`,
since the user has authorized nothing for that client yet. Return an
`authorizedScope` only for a grant the user has actually made.

A request with `prompt=consent` reaches the handler even when the scope is
already authorized, and the handler's fifth argument carries `prompt` so it can
ask again instead of reusing a stored decision. A server with no handler cannot
ask, so it answers `prompt=consent` with `consent_required`. Under `prompt=none`
the server never shows the page a handler returns; it redirects with
`consent_required` instead. See
[Honor `prompt`, `max_age` and `acr_values`](#honor-prompt-max_age-and-acr_values).

## Error responses

The OAuth endpoints answer every error in the RFC 6749 §5.2 format:
`{ error, error_description, error_uri }` as `application/json`, with
`error_description` and `error_uri` present when the error has them. That
covers token, revocation, introspection, device authorization, end-session,
metadata, OIDC metadata and JWKS, and the authorize endpoint when it cannot
redirect. Revocation and introspection (RFC 7009, RFC 7662) and device
authorization (RFC 8628) take their error format from RFC 6749 §5.2. The
client-authenticated endpoints also send `Cache-Control: no-store` and
`Pragma: no-cache`, and a `WWW-Authenticate: Basic` challenge on a `401` when
the client authenticated with an `Authorization` header.

`errorFormat` does not change these responses. It governs only refusals from
the server's protected resources: `protect()`, `handleAuthError` and the
UserInfo endpoint. With `errorFormat: "problem-details"`, those answer RFC 9457
problem details as `application/problem+json`, as a resource server does.

## Form parameter cardinality

The token, revocation, introspection and device-authorization handlers reject
repeated recognized singleton form parameters with `400 invalid_request`, even
when the values are identical. The check runs before `resolve`, client
authentication, grant execution or token lookup. The refusal is in the RFC 6749
format with `Cache-Control: no-store` and `Pragma: no-cache`, whatever
`errorFormat` is set to.

| Endpoint / grant             | Singleton form parameters               |
| ---------------------------- | --------------------------------------- |
| All four endpoints           | `client_id`, `client_secret`            |
| Token, all grants            | `grant_type`                            |
| Token, `authorization_code`  | `code`, `redirect_uri`, `code_verifier` |
| Token, `refresh_token`       | `refresh_token`, `scope`                |
| Token, `client_credentials`  | `scope`                                 |
| Token, `password`            | `username`, `password`, `scope`         |
| Token, device-code grant     | `device_code`                           |
| Revocation and introspection | `token`, `token_type_hint`              |
| Device authorization         | `scope`                                 |

The token handler selects the grant-specific fields from the single raw
`grant_type`. It leaves another grant's fields and unknown extensions alone.
Repeated `resource` and `audience` values are preserved, as are custom-grant
extension fields; your custom grant owns their validation. This check does not
validate authorization-query, callback or end-session parameters.

[RFC 6749 §3.2](https://www.rfc-editor.org/rfc/rfc6749.html#section-3.2) and
[RFC 8628 §3.1](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.1)
prohibit repeated request parameters at their respective endpoints. Revocation
uses the
[RFC 7009 §2.2.1](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2.1)
error format. For introspection, refusing repeated scalar `token` and
`token_type_hint` fields is the package's parsing policy;
[RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.1) does
not state a general prohibition on repeated extension parameters. The multivalue
resource/audience conventions in
[RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707.html#section-2) and
[RFC 8693 §2.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1) remain
available to extensions.

## Refresh-token rotation and reuse detection

The `RefreshTokenGrant` rotates on every refresh: it revokes the presented token
and saves its replacement, carrying the original `familyId` **and**
`familyCreatedAt` forward so an entire rotation chain shares one family and one
anchor.

Your token service has to round-trip both fields — persist them on `saveRefreshToken` and
return them from `getRefreshToken` / `getRevokedRefreshToken`. Dropping
`familyId` disables reuse detection; dropping `familyCreatedAt` disables the
absolute family cap below, and neither failure announces itself: rotation keeps
working and the tests you would write against a single refresh still pass.

When a refresh requests a narrower access scope, store `refreshScope`
alongside `scope` in the same atomic rotation. The former preserves the
original grant for later refreshes, subject to current policy. The latter
controls the new access token. Introspection uses the scope of the credential
being checked. See the [refresh scope upgrade](../../upgrades/refresh-scope.md)
before rolling out new writers.

A record returned from `getRefreshToken` or `getRevokedRefreshToken` may carry
an empty `accessToken`. The server never reads the access token from those
lookups, so a store that keeps only digests returns `""` there, as
`MemoryTokenStore` does; it hands the record back to your own `revoke` and
`rotate` unchanged. A refresh token presented for
introspection reaches your `canIntrospectToken` and `introspectionClaims` hooks
with the refresh grant in `scope`. Those hooks may see an empty `accessToken`
and must not rely on it. `save`, `saveRefreshToken`, `rotate` and the exchange methods return the
record they were given, access token included: that value becomes the
response's `access_token`.

## Capping a rotation family's absolute lifetime

Rotation renews the refresh token's lifetime every exchange, so a client that
refreshes often enough holds a credential forever. Implement the token
policy's `refreshTokenFamilyExpiresAt(client, user, familyCreatedAt, scope?)`
to put an
absolute ceiling on the family. That gives you the sliding-window-with-maximum
shape: each exchange renews the refresh token, but the whole chain still dies at
a fixed point measured from when the family started.

Use the following policy in the first Hono server example. Extend its
`AppClient` with the optional limit shown here and pass `tokenPolicy` in
place of the default. A refresh token can have no user, so this policy
reads the limit from the client.

```ts
import type { Client } from "@udibo/oauth2/server";
import {
  defaultTokenPolicy,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";

interface AppClient extends Client {
  id: string;
  refreshTokenMaxLifetimeSeconds?: number;
}

interface AppUser {
  id: string;
}

const tokenPolicy: TokenPolicy<{ client: AppClient; user: AppUser }> = {
  ...defaultTokenPolicy<{ client: AppClient; user: AppUser }>(),
  refreshTokenFamilyExpiresAt(
    client: AppClient,
    _user: AppUser | undefined,
    familyCreatedAt: Date,
  ): Promise<Date | undefined> {
    return Promise.resolve(
      client.refreshTokenMaxLifetimeSeconds == null ? undefined : new Date(
        familyCreatedAt.getTime() + client.refreshTokenMaxLifetimeSeconds * 1000,
      ),
    );
  },
};
```

Every rotation's access and refresh expiries are clamped to the date you return,
and once it has passed the exchange answers `invalid_grant`, so the client must
obtain a fresh authorization. `defaultTokenPolicy()` implements the method
from its service-wide `refreshTokenMaxLifetimeSeconds` option. It throws a
`TypeError` if that value is shorter than `refreshTokenLifetimeSeconds`.
Define your own method, as above, to cap per client. Returning `undefined`
leaves the family uncapped. A record with no
`familyCreatedAt` (one stored before you added the cap) rotates once uncapped
and is anchored from then on.

Reuse detection rests on two token service methods: keep revoked refresh-token
records findable via `getRevokedRefreshToken`, and implement
`revokeFamily(familyId)` to kill every token in a chain. When a rotated-out token is replayed — stolen, or a client
raced itself — the grant revokes the whole family so neither party keeps a live
session, then invokes your `onTokenReuse` hook so the event lands in your audit
log:

```ts
import {
  type ClientService,
  RefreshTokenGrant,
  type RefreshTokenStore,
  type TokenGenerator,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";
import type { Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const clientService: ClientService<{ client: AppClient; user: AppUser }>;
declare const tokenService: RefreshTokenStore<{ client: AppClient; user: AppUser }>;
declare const tokenPolicy: TokenPolicy<{ client: AppClient; user: AppUser }>;
declare const tokenGenerator: TokenGenerator<{ client: AppClient; user: AppUser }>;
declare const auditLog: {
  record(entry: Record<string, unknown>): Promise<void>;
};

const refreshGrant = new RefreshTokenGrant<{ client: AppClient; user: AppUser }>({
  onTokenReuse: async (event) => {
    await auditLog.record({
      type: "refresh_token_reuse_detected",
      familyId: event.familyId,
      clientId: event.client.id,
      userId: event.user?.id,
      familyRevoked: event.familyRevoked,
    });
  },
});
```

A `getRevokedRefreshToken` that forgets revoked records disables reuse
detection silently: a replayed token simply fails with `invalid_grant`, and a
theft can't be distinguished from a typo. `MemoryTokenStore` keeps them, so
the detection path is exercisable in tests.

### Atomic rotation

Implement `rotate(current, next)` so a refresh claims the presented token and
saves its successor as one step. It resolves the saved successor, or
`undefined` with nothing saved when `current` was already claimed or revoked, or
its family has been revoked; the grant answers `undefined` with `invalid_grant`.
Stamp the rotated-out record with `rotatedAt`, or `replayGraceSeconds` and the
revocation endpoint's family revocation stop applying. A concurrent refresh
either claims the token first or loses the claim and gets a plain
`invalid_grant`. `MemoryTokenStore` implements it.

When your `rotate` awaits I/O between its claim and its insert, as a database
transaction does, `revokeFamily` must still be linearizable with it: once
`revokeFamily` resolves, the family has no live member and no later `rotate` of
a member succeeds, and a `rotate` that committed before it began has its
successor revoked. Taking one lock per family, first in both methods, meets
this: a revocation that would otherwise run while a rotation is between its
claim and its insert waits, then sees and revokes the successor. Prove it with
`runTokenRotationContractTests` (see
[testing](testing.md#persistent-storage-contracts)).

### Replay grace for clients that race themselves

Reuse detection cannot tell a thief from a client that raced itself. A
backend-for-frontend whose instances do not coordinate refreshes, or a browser
request that still carries a session cookie from before a refresh, can present
a refresh token its own concurrent request just rotated. That revokes the
family and signs the user out. `replayGraceSeconds` on `RefreshTokenGrant`,
off by default, gives that straggler a plain `invalid_grant` instead:

```ts
import {
  type ClientService,
  RefreshTokenGrant,
  type TokenReuseEvent,
  type RefreshTokenStore,
  type TokenGenerator,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";
import type { Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const clientService: ClientService<{ client: AppClient; user: AppUser }>;
declare const tokenService: RefreshTokenStore<{ client: AppClient; user: AppUser }>;
declare const tokenPolicy: TokenPolicy<{ client: AppClient; user: AppUser }>;
declare const tokenGenerator: TokenGenerator<{ client: AppClient; user: AppUser }>;
declare function onTokenReuse(
  event: TokenReuseEvent<{ client: AppClient; user: AppUser }>,
): Promise<void>;

const refreshGrant = new RefreshTokenGrant<{ client: AppClient; user: AppUser }>({
  replayGraceSeconds: 10,
  onTokenReuse,
});
```

The grace applies only when all of these hold: the replayed token was rotated
out by the grant (not revoked any other way), it was rotated within the last
`replayGraceSeconds`, and its family still has a live refresh token. Then the
family keeps that token and `onTokenReuse` does not fire. Any other replay
revokes the family and raises the event as before.

The cost is real: a stolen refresh token replayed within the window after the
legitimate client rotated it goes unflagged. It cuts the other way too: when a
thief rotates a stolen live token first, the legitimate client's replay within
the window is refused without revoking the family, so the thief keeps the
session, the user is the one signed out, and `onTokenReuse` does not fire.
Keep the window to seconds, and
prefer fixing the race at the client, for example with `HonoBff`'s
`RefreshLockStore` on a shared session store.

The grace needs two things from your token service. `rotate` stamps the
rotated-out record with `rotatedAt`, which `getRevokedRefreshToken` returns, and
`hasLiveRefreshToken(familyId)` reports whether the family still has a live
token. `MemoryTokenStore` implements both. `runTokenStoreContractTests`
checks both.

By default the grant measures the window by comparing `rotatedAt` with its own
clock. If your store stamps `rotatedAt` from its own clock, such as the
database's, and several application instances share it, their clocks can
disagree with the store's and with each other. Implement
`isWithinReplayGrace(tombstone, graceSeconds)` and the grant asks the store
instead, so every instance judges the window on the clock that stamped it:

```ts
import type { Client, RefreshToken } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
}

declare const db: {
  queryOne<T>(sql: string, params: unknown[]): Promise<T | undefined>;
};
declare function hashToken(token: string): Promise<string>;

async function isWithinReplayGrace(
  tombstone: RefreshToken<{ client: AppClient; user: AppUser }>,
  graceSeconds: number,
): Promise<boolean> {
  const row = await db.queryOne<{ within: boolean }>(
    `SELECT rotated_at >= now() - make_interval(secs => $2) AS within
       FROM refresh_tokens WHERE token_hash = $1`,
    [await hashToken(tombstone.refreshToken.expose()), graceSeconds],
  );
  return row?.within ?? false;
}
```

`graceSeconds` can be fractional. The grant asks only when
`replayGraceSeconds` is above zero and the tombstone carries `rotatedAt` and a
`familyId`, and the family still needs a live token. The grant also bounds
the store's answer by its own clock with five minutes of tolerance for skew:
once `rotatedAt` is more than `graceSeconds` plus five minutes in the past, or
more than five minutes in the future, the replay is treated as reuse whatever
the store says. A store check with an arithmetic mistake can then excuse
replays for minutes at most, not for the family's whole life. `MemoryTokenStore`
implements it on its own clock, and `runTokenStoreContractTests` checks that
a store's answer turns false once the window has passed and that the store
still returns the tombstone inside it.

## Revocation and introspection

Both endpoints require client authentication, both take `token` and an optional
`token_type_hint`, and on both the hint **orders the lookup rather than
restricting it**: a token labelled `access_token` that turns out to be a refresh
token is still found, and vice versa. A mislabelled token is therefore still
revoked, and still introspected.

**`POST /revoke` only revokes tokens issued to the authenticated client.** The
server resolves the presented token, compares its `client.id` against the client
that authenticated, and revokes only on a match — RFC 7009 §2.1. It answers
`200` regardless: for a match, for another client's token, for an unknown token,
and for one already revoked. That uniformity is deliberate (§2.2) — the endpoint
must not become an oracle for whether a token exists or who owns it — which also
means **a caller cannot tell a successful revocation from a refused one.**
Revocation uses the resolved token kind, not the hint.

**Revoking a refresh token that rotation already replaced revokes its whole
family.** A sign-out can present a token the client's own refresh rotated a
moment earlier: a backend-for-frontend's logout request still carries the
session from before a refresh that is in flight. That token is no longer live,
so revoking it alone would leave the successor working. When the presented
token is not live, or was live but `revoke` answered `false` because a
concurrent rotation claimed it first, the endpoint asks
`getRevokedRefreshToken` for it. If the
record carries `rotatedAt` and a `familyId`, and was issued to the
authenticated client, the endpoint calls `revokeFamily`, and the successor and
its access tokens die with it. RFC 7009 §2.1 allows a server to revoke related
tokens this way, and the answer is the same `200` either way.

Three cases revoke nothing more. A token revoked other than by rotation has no
`rotatedAt`, so presenting it again does not cascade. A rotated-out token issued
to another client leaves that client's family alone. A token service whose
`rotate` does not stamp `rotatedAt` keeps the earlier behavior: the endpoint
answers `200` and the successor stays live until it expires.
`replayGraceSeconds` excuses a
straggling refresh only, never a revocation, and this path does not call
`onTokenReuse`, since a sign-out is not a replay. It calls the server's
`onRotatedOutRevocation` instead, once, with the family, the client, the user
and whether `revokeFamily` revoked anything, so you can record it next to your
reuse events. `runTokenStoreContractTests`
checks that `getRevokedRefreshToken` returns the family and client from a
rotated-out token.

Return the tombstone from `getRevokedRefreshToken` unconditionally. Apply a
replay grace through `replayGraceSeconds`, judged on the store's clock by
`isWithinReplayGrace` when the application's clock cannot be trusted, never by
hiding recently rotated tombstones in the store: a hidden tombstone also hides
the family from a sign-out that races the refresh.

Because [`rotate`](#atomic-rotation) claims the token and saves its successor
in one step, a revocation cannot land between them, provided `revokeFamily` is
linearizable with it.

This puts a real requirement on your token service: `getRefreshToken` must
return live refresh tokens. A service whose `getRefreshToken` returns
`undefined` for tokens that exist will silently no-op every refresh-token
revocation and report `active: false` for every live refresh token, with a `200`
either way and nothing in the logs.

**Configure `canIntrospectToken` to authorize introspection.** The callback on
`AuthorizationServerOptions` receives the authenticated client, the resolved
token and its actual kind (`access_token` or `refresh_token`). Return false to
answer only `{ active: false }`; claims enrichment runs only after
authorization. An error fails the request closed. Without this policy, the
endpoint preserves its separate resource-server behavior: every admitted client
can inspect any live token. Choose the policy when mounting the endpoint, and
remember that a public client ID does not authenticate its holder. See
[Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#spec-level-gaps).

Introspection answers for **refresh** tokens too: a live one reports
`active: true` with `exp` from its own expiry and carries **no** `token_type`,
while an access token carries `token_type: "Bearer"`. A caller that must
distinguish them checks `token_type`; one that treats any `active: true` as a
valid access token will accept a refresh token presented as a bearer.

## Discovery metadata

`GET /.well-known/oauth-authorization-server` serves the RFC 8414 document built
from your resolved context: `issuer` (required — metadata requests fail without
it), the endpoint URLs, `grant_types_supported` (the keys of your `grants` map),
`scopes_supported`, `code_challenge_methods_supported`, and the token-endpoint
auth methods (`client_secret_basic`, `client_secret_post`, `none`).
`code_challenge_methods_supported` is **derived** from the registered
authorization-code grant's own `challengeMethods` — only own, callable entries
count — so registering an extra method advertises it and dropping `S256`
un-advertises it, and the field is omitted entirely when no authorization-code
grant is registered. It reports what the server will actually accept rather than
a fixed string.

`claims_supported` is yours to state: the server does not derive it. Set
`claimsSupported` on the server options, or return it from `resolve`,
exactly as `scopesSupported` works; the context's value wins,
including an empty array, and the field is omitted when neither is set. List
every claim your ID tokens and UserInfo responses can carry: `sub`, the ones
your `userClaims` adds, and `auth_time`, `acr` and `amr` when you report them.

Both discovery documents are sent with `Cache-Control: no-store` unless you set
`discoveryCacheControl` on the server options, for example
`"public, max-age=300, must-revalidate"`. The default is conservative because
a `resolve` callback can answer differently per request; choose a shared-cache policy once
the URL alone determines the document. With the two options a host has no
reason to parse and re-serialize the document.

`device_authorization_endpoint` is listed only when a device authorization
grant is registered, or when your resolved context sets
`deviceAuthorizationEndpoint` explicitly. The revocation and introspection
endpoints are always listed.

With an authorization-code grant registered, the document also carries
`prompt_values_supported`: `none`, `login` and `consent` unless you set
`promptValuesSupported`. The OIDC discovery document adds
`acr_values_supported` when you set `acrValuesSupported`.

`token_endpoint_auth_methods_supported` always carries `none` — the RFC 7591
method for a client with no secret — because the token endpoint accepts it
unconditionally: a request that presents only `client_id` reaches your
`clientService.getAuthenticated` with no secret (an authorization-code exchange
carrying a `code_verifier` looks the client up with `clientService.get` instead,
when `requireClientAuthentication` is explicitly `false`), and resolving a
public client there is part of that interface's contract. There is no option
that switches it off, and `requireClientAuthentication` on the
authorization-code grant does not (it constrains confidential clients that send
a `code_verifier` in place of their secret). Whether a given client may
authenticate with `none` is still decided per client, by whether it has a
secret; discovery describes the endpoint, not which clients you registered. A
public client that presents a non-empty `client_secret` anyway is refused with
`invalid_client` rather than authenticated as public — it was issued no secret,
so the request is misconfigured — and the contract suite pins that answer. The
one grant that refuses `none` is `client_credentials`: RFC 6749 §4.4 limits it
to confidential clients, so a request for it that presents no secret is refused
with `invalid_client`. Clients that discover — including this package's
`DirectClient` via `discover()` — configure themselves from it, so keep the
advertised endpoints matching where you actually mounted the routes.

## Test OIDC discovery and key rotation in Node.js

After a signing key change, a client that fetches your public keys still
needs to find the key that signed its existing token. The signing key
provider can keep both public keys available while selecting only the
new key for signing.

This Node.js server exposes just two read-only routes, the OpenID Connect
discovery document and the JSON Web Key Set (JWKS). It uses the configured
public issuer even though requests arrive over a loopback listener.
The test creates two temporary ES256 keys in memory.

With Node.js 22.18 or later, run `npm install @udibo/oauth2`. Save the
example as `keys.mts` and run `node keys.mts`.

```ts
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import {
  AuthorizationCodeGrant,
  AuthorizationServer,
  generateSigningKey,
  RotatingSigningKeyProvider,
} from "@udibo/oauth2/server/authorization";
import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";

const issuer = "https://login.example";
const discovery = "/.well-known/openid-configuration";
const current = await generateSigningKey();
const previous = await generateSigningKey();
const signingKeys = new RotatingSigningKeyProvider({
  current: [current],
  previous: [previous],
});
const { services } = await createMemoryAuthorizationServer({ issuer });
const provider = new AuthorizationServer({
  issuer,
  services,
  grants: { authorizationCode: new AuthorizationCodeGrant() },
  scopesSupported: ["openid"],
  signingKeys,
  requireOidc: true,
});

const server = createServer(async (req, res) => {
  if (req.url !== discovery && req.url !== "/jwks") {
    res.writeHead(404).end();
    return;
  }
  if (req.method !== "GET") {
    res.writeHead(405, { Allow: "GET" }).end();
    return;
  }
  try {
    const request = new Request(issuer + req.url);
    const answer = req.url === discovery
      ? await provider.handleOidcMetadataRequest(request)
      : await provider.handleJwksRequest(request);
    const body = await answer.text();
    res.writeHead(answer.status, Object.fromEntries(answer.headers)).end(body);
  } catch {
    res.writeHead(500).end();
  }
});

server.listen(0, "127.0.0.1");
try {
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address === "object");
  const local = "http://127.0.0.1:" + address.port;
  const response = await fetch(local + discovery);
  assert.equal(response.status, 200);
  const metadata = await response.json();
  assert.equal(metadata.issuer, issuer);
  assert.equal(metadata.jwks_uri, issuer + "/jwks");
  const jwks = await fetch(local + "/jwks");
  assert.equal(jwks.status, 200);
  const keys: { kid: string }[] = (await jwks.json()).keys;
  assert.equal(keys.length, 2);
  assert(keys.every((key) => !("d" in key)));
  const ids = new Set(keys.map((key) => key.kid));
  assert(ids.has(current.kid) && ids.has(previous.kid));
  assert.equal((await signingKeys.getSigningKey()).kid, current.kid);
  console.log(response.status, jwks.status, keys.length);
} finally {
  server.close();
}
```

Expect `200 200 2`. Both public key IDs appear in the JWKS. The signing
provider selects the current key, and neither published key contains the
private EC parameter `d`. Remove the previous key from the fixture and the
key count check fails.

For a planned rotation, keep the old public key available until tokens
signed with it have expired. Account for how long clients cache your
JWKS when introducing the new key. Keep the same key set across replicas.
This check covers key publication and selection. A working provider also
needs the [authorization and token routes](#mount-the-endpoints) and a login flow.
[Check the API's token reader](protect-an-api.md#test-opaque-and-jwt-access-tokens-together)
before switching a client to JWT access tokens.

## Turning on OIDC issuance

Everything above is plain OAuth2: clients get access tokens but learn nothing
portable about the user. OpenID Connect adds the `id_token` — a signed JWT
asserting who authenticated — plus the JWKS and UserInfo endpoints. The whole
surface switches on with one option: `signingKeys`.

### Generate and persist a signing key

Keys are ES256 by default; a relying party that needs RS256 can have it (see
[RS256 ID tokens](#rs256-id-tokens)), and post-quantum ML-DSA keys are
available too (see [ML-DSA ID tokens](#ml-dsa-id-tokens)). Generate a key
**once**, export the private JWK, and store it as a secret; every instance of a
multi-instance deploy must load the same key, because an ephemeral per-instance
key would fail verification across instances — see
[the multi-instance rule](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#the-multi-instance-rule) for
the other state this applies to.

The package's CLI generates one. Run it once and put the printed JWK in your
secret manager as `OIDC_SIGNING_KEY`:

```sh
npx udibo-oauth2 oidc keygen
```

The JWK goes to stdout as a single line ready to paste into a secret store; the
notes about handling it go to stderr, so piping stdout straight into your secret
store — `… oidc keygen | gh secret set OIDC_SIGNING_KEY`, or your provider's
equivalent — carries the key and nothing else. Nothing is written to disk and
the command makes no network requests.

The exported JWK contains the private key material — guard it like any
credential. At boot, load it:

```ts
import {
  importSigningKeyJwk,
  StaticSigningKeyProvider,
} from "@udibo/oauth2/server/authorization";

const signingKey = await importSigningKeyJwk(
  JSON.parse(process.env.OIDC_SIGNING_KEY!),
);
const signingKeys = new StaticSigningKeyProvider([signingKey]);
```

`StaticSigningKeyProvider` covers the fixed-key case. For rotation, use
`RotatingSigningKeyProvider`, which signs with the current key and publishes
previous public keys, or implement the `SigningKeyProvider` interface yourself:
`getSigningKey()` returns the key new tokens sign with, and `getPublicJwks()`
returns every public key a verifier may still need (current plus
not-yet-expired old keys). See
[Signing keys and rotation](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#signing-keys-and-rotation).

### RS256 ID tokens

OpenID Connect Core §15.1 makes RS256 mandatory to implement for an OpenID
Provider, and some relying parties verify nothing else. To serve them, generate
an RS256 key next to the ES256 one and persist it the same way:

```sh
npx udibo-oauth2 oidc keygen --alg RS256
```

Pass both keys to the provider. The first is the default, so keep ES256 first:

```ts
import {
  importSigningKeyJwk,
  StaticSigningKeyProvider,
} from "@udibo/oauth2/server/authorization";

const signingKeys = new StaticSigningKeyProvider([
  await importSigningKeyJwk(JSON.parse(process.env.OIDC_SIGNING_KEY!)),
  await importSigningKeyJwk(JSON.parse(process.env.OIDC_RS256_SIGNING_KEY!)),
]);
```

Then set `idTokenSignedResponseAlg: "RS256"` on each client that needs it
(the `id_token_signed_response_alg` client metadata from OpenID Connect Dynamic
Client Registration). Other clients keep ES256 ID tokens. Discovery lists both
algorithms in `id_token_signing_alg_values_supported`, and `/jwks` publishes
both public keys. A client that asks for an algorithm the provider has no
current key for gets a `server_error` from the token endpoint, so add the key
before you change the client.

`RotatingSigningKeyProvider` takes the same list as `current`, with one key per
algorithm. A custom `SigningKeyProvider` that holds RS256 keys sets
`signingAlgorithms` and returns the key for the algorithm `getSigningKey(alg)`
names.

### ML-DSA ID tokens

ML-DSA-44, ML-DSA-65 and ML-DSA-87 are the post-quantum signatures of FIPS 204,
which RFC 9964 registers for JOSE with the `AKP` key type. They need a runtime
whose Web Crypto implements them, such as Node.js 24.7 or later; on an older
runtime, generating or importing an ML-DSA key fails with an error that says
so. Generate a key the same way:

```sh
npx udibo-oauth2 oidc keygen --alg ML-DSA-44
```

The JWK is an `AKP` key whose private part is the 32-byte seed. Add it to the
provider next to your ES256 key, then set `idTokenSignedResponseAlg:
"ML-DSA-44"` on each client that verifies ML-DSA, exactly as for
[RS256](#rs256-id-tokens). To sign every client's tokens with it, put the ML-DSA
key first, since the first key is the default. Few client libraries verify
ML-DSA yet, so check a client's library before you switch it. This package's
`DirectClient` verifies them when `idTokenAlgorithms` names the level, such as
`idTokenAlgorithms: ["ML-DSA-44", "ES256"]`.

ML-DSA signatures are large: 2,420 bytes for ML-DSA-44, 3,309 for ML-DSA-65 and
4,627 for ML-DSA-87, before base64url adds a third. An ID token with a typical
claim set is about 3.8 KB with ML-DSA-44 and about 4.9 KB with ML-DSA-65. A
browser only guarantees 4 KB per cookie, so a client that keeps ID tokens in a
cookie fits only ML-DSA-44.

The server refuses to issue an ID token longer than `maxIdTokenBytes`, 3,900
bytes by default, so a token a browser would drop fails the token request
instead. The request gets `server_error`, and the error (surfaced with
`throwOnError`) names the token's size, algorithm and client. A refresh
leaves an oversized ID token out of its response instead, as OpenID Connect
allows, so the client still receives its new refresh token, and logs the
omission with `console.error`. `HonoBff` keeps the session's earlier ID token
when a refresh response has none; `DirectClient` drops it, and its `getUser()`
falls back to the UserInfo endpoint when one is configured. To sign with
ML-DSA-65 or ML-DSA-87, raise `maxIdTokenBytes` on the `AuthorizationServer`,
and only for deployments whose clients keep ID tokens server-side.

[Change signing algorithms and token formats](https://github.com/udibo/oauth2/blob/main/docs/change-signing-algorithms.md)
walks through moving a running deployment to ML-DSA one client at a time.

### Configure claims

Add `signingKeys` — plus the two claim hooks — to the server options:

```ts
import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
import type {
  AuthorizationServerGrants,
  AuthorizationServerServices,
  SigningKeyProvider,
} from "@udibo/oauth2/server/authorization";
import { Scope, type Client } from "@udibo/oauth2/server";

interface AppClient extends Client {
  id: string;
}

interface AppUser {
  id: string;
  username?: string;
  name?: string;
  email?: string;
  emailVerified?: boolean;
}

declare const services: AuthorizationServerServices<{ client: AppClient; user: AppUser }>;
declare const grants: AuthorizationServerGrants<{ client: AppClient; user: AppUser }>;
declare const signingKeys: SigningKeyProvider;

const authServer = new HonoAuthorizationServer<{ client: AppClient; user: AppUser }>({
  services,
  issuer: "https://auth.example.com",
  grants,
  scopesSupported: ["openid", "profile", "email", "read", "write"],
  signingKeys,
  userClaims: (user, scope) => {
    const claims: Record<string, unknown> = {};
    if (scope?.has("profile")) {
      claims.preferred_username = user.username;
      claims.name = user.name;
    }
    if (scope?.has("email") && user.email) {
      claims.email = user.email;
      claims.email_verified = user.emailVerified ?? false;
    }
    return claims;
  },
});
```

The `sub` claim is always the user's `id`: your user type extends
`User`, whose `id` is a stable, non-empty string, and every access
token, ID token, UserInfo and introspection response states it. `userClaims`
releases the
optional claims, and the scope parameter is how you honor the standard `profile`
and `email` scopes — release each claim only when its governing scope was
granted. The protocol claims always win: `sub`, `iss`, `aud`, `iat`, `exp`, and
`nonce` are stamped over anything `userClaims` returns.

### What switches on

With `signingKeys` configured:

- **The token endpoint mints an `id_token`** alongside the access token for
  user-bound grants whose scope includes `openid`. If the client sent a `nonce`
  on the authorize request, it is bound to the code and echoed into the
  `id_token` for the client to verify — replay protection the relying party
  enforces.
- **`GET /jwks`** serves your public keys, and **`GET`/`POST /userinfo`**
  answers bearer-token requests (the token must carry the `openid` scope and a
  user) with `sub` plus your `userClaims`.
- **`GET /.well-known/openid-configuration`** serves the discovery document with
  the OIDC members (`jwks_uri`, `userinfo_endpoint`,
  `id_token_signing_alg_values_supported`, which lists the provider's
  algorithms, `["ES256"]` by default). Without `signingKeys`,
  this endpoint — and JWKS and UserInfo — return 404, so relying parties fail
  fast instead of reading a document missing its required members.

Set `jwksEndpoint` and `userinfoEndpoint` beside `issuer` if the
issuer-derived defaults (`${issuer}/jwks`, `${issuer}/userinfo`) don't match
where you mounted the routes.

The same `signingKeys` can also back **JWT access tokens**: pass
`jwtTokenGenerator({ signingKeys, issuer, audience })` to your grants as their
`tokenGenerator`, and resource servers can validate offline
against your JWKS endpoint — see
[Protect an API](./protect-an-api.md#strategy-2-local-jwt-validation-against-the-jwks-endpoint).
The token store still persists the JWT string, so revocation and introspection
keep working exactly as with opaque tokens. The JWT's `exp` is the earlier of
the generator's `lifetimeSeconds` and the expiry the grant stores for the token
(the token policy's `accessTokenExpiresAt`, clamped to any refresh-family cap),
so an offline verifier stops accepting the token when the server does.

The generator refuses to issue an access token longer than its
`maxTokenBytes`, 7,900 bytes by default, since the token travels in the
`Authorization` header and common proxies cap one header at 8 KB. Every
signing algorithm fits with a typical claim set; a large `userClaims` result
with ML-DSA-87 is the case that reaches it.

#### Choose each client's access token algorithm and format

Two client settings change how the generator issues a client's access tokens,
with no code change:

- `accessTokenSignedResponseAlg` signs the client's JWTs with that algorithm,
  such as `"ML-DSA-44"` for an API that verifies ML-DSA, while other clients
  keep the provider's default key. The provider must hold a current key for
  it, or the token request fails with `server_error`.
- `accessTokenFormat: "opaque"` issues the client a random access token instead
  of a JWT. Resource servers resolve it through introspection, as with the
  default token service. `"jwt"`, or leaving it unset, keeps signed JWTs.

Both take effect for tokens issued after the change; tokens already issued stay
valid until they expire. `idTokenSignedResponseAlg` does the same for the
client's ID tokens.

To refuse a setting at configuration time rather than on a sign-in, call
`checkClientTokenSizes` when a client is created or its settings change. It
signs representative tokens with the client's algorithms and the claims a
typical user receives, returns their expected sizes, and throws when an
algorithm has no current key or a token would exceed its budget:

```ts
import {
  checkClientTokenSizes,
  generateSigningKey,
  StaticSigningKeyProvider,
} from "@udibo/oauth2/server/authorization";

const signingKeys = new StaticSigningKeyProvider([
  await generateSigningKey(),
  await generateSigningKey({ alg: "ML-DSA-44" }),
]);

const sizes = await checkClientTokenSizes(
  {
    id: "orders-api-client",
    idTokenSignedResponseAlg: "ES256",
    accessTokenSignedResponseAlg: "ML-DSA-44",
  },
  {
    signingKeys,
    issuer: "https://auth.example.com",
    idTokenClaims: { name: "Ada Lovelace", email: "ada@example.com" },
    audience: "https://orders.example.com",
    scope: "orders:read orders:write",
  },
);
console.log(sizes.accessToken?.bytes);
```

Pass the same `maxIdTokenBytes` and `maxAccessTokenBytes` your server and
generator use when you have raised them, and `idToken: false` for a client
whose grants never issue an ID token. The estimate assumes a 43-character
nonce, `auth_time` and a DPoP binding; a longer nonce, an `acr` claim or a
token-exchange `act` claim makes the issued token larger, and issuance still
enforces the budget then.

An opaque access token carries no `aud` of its own: the generator's `audience`
applies only to JWTs. Introspection reports an audience only for a token bound
to an RFC 8707 resource, and `IntrospectionTokenReader` checks none. If one
authorization server serves several APIs and you switch a client to opaque
tokens, have each API check the introspected `client_id`, or bind the client's
tokens to a resource with a `ResourcePolicy` and have each API
check the introspected `aud`, so a token meant for one API is not accepted by
another.

The generator's `userClaims` option is the same seam the server's `userClaims`
option gives the id_token, so one claims computation (roles, permissions, an
organization) can feed both. It runs only when a resource owner is behind the
token — a client-credentials token never carries user claims — and the protocol
claims (`iss`, `sub`, `aud`, `client_id`, `iat`, `exp`, `jti`, `scope`, `act`,
`cnf`) always win over anything it returns. An `scp` it returns is dropped,
since token readers take `scp` as the scope.

### Preserve the authentication event

Return `authenticationContext` from your `authenticateUser` callback when your
application has verified evidence for `auth_time` (Unix seconds), `acr`, or
`amr`. Omit any claim you cannot establish. Session creation, a refresh, or a
federated callback alone does not prove when or how the user authenticated.

The authorization code captures a snapshot. Its tokens and every refresh
generation retain that event even if the user later signs in with stronger
authentication. Your code store must persist and restore
`AuthorizationCode.authenticationContext`; your token store must do the same for
`Token.authenticationContext`, including refresh records. Leave legacy records
without context rather than backfilling timestamps.

### Sign in as someone else

When a person acts as a user, such as a support person signed in to a
customer's account, return `actor` (an RFC 8693 `act` claim) beside `user`
from `authenticateUser`:

```ts
import type { ActorClaim } from "@udibo/oauth2/server";

const actor: ActorClaim = { sub: "support-7", client_id: "support-console" };
```

`sub` names the person acting, and `client_id` names the client they signed
in through. The code records the actor, the access token names it in `act`
(introspection and the token readers report it), and no refresh token is
issued, so the session ends when that access token expires. Your code store
must persist and restore `AuthorizationCode.actor` (run the contract suite
with `supportsActor: true`), and your token store must keep `Token.actor`; the
grant refuses a code or token whose store dropped it.

The ID token and UserInfo name the actor in `act` too, so a relying party,
including the library's own clients and BFF session (whose `user` holds the ID
token's claims), can tell the session is not the user's own. The server sets
`act` itself: whatever `userClaims` returns for `act` is replaced, or removed
when there is no actor. `offline_access` is dropped from the granted scope, so
the client is never told it holds offline access.

Rules for an actor session:

- **Nothing is saved as the user's own act.** At the authorization endpoint
  the library writes only the authorization code. The consent handler's
  fourth argument carries `actor`; a consent given then is the actor's, so
  never remember it as the user's `authorizedScope`.
- **Refuse what the user must do themselves.** The library cannot see your
  device approval page or your passkey, password and MFA enrolment. While a
  person is signed in as someone else, refuse device approvals and credential
  changes in your own routes.
- **`auth_time`, `acr` and `amr` describe the actor's sign-in.** Report the
  authentication context of the person acting, never the user's last sign-in.
- Only `response_type=code` is served, so the actor always reaches the client
  through a code and a token request.

Claims are opt-in through the existing hooks. Use the credential's context in
each response, rather than looking up the current session:

```ts
import type { AuthenticationContext } from "@udibo/oauth2/server";

const claims = (event?: AuthenticationContext): Record<string, unknown> => ({
  ...event,
});

const oidcClaims = (
  _user: unknown,
  _scope: unknown,
  event?: AuthenticationContext,
): Record<string, unknown> => claims(event);

const accessTokenClaims = (
  _user: unknown,
  _scope: unknown,
  _client: unknown,
  event?: AuthenticationContext,
): Record<string, unknown> => claims(event);

const introspectionClaims = (
  token: { authenticationContext?: AuthenticationContext },
): Record<string, unknown> => claims(token.authenticationContext);
```

Set `AuthorizationServer.userClaims` to `oidcClaims` for ID tokens and UserInfo,
`jwtTokenGenerator`'s `userClaims` to `accessTokenClaims` for JWT access
tokens, and `AuthorizationServer.introspectionClaims` to `introspectionClaims`.
A generator receives the event as the request's `authenticationContext`.
Tokens without a resource owner receive no event context.

The ID token's `auth_time` and `acr` come from the credential's recorded
context, whatever `userClaims` returns: each is present exactly when the context
has it, so a claims hook cannot report a stronger or more recent sign-in than
the one the code captured.

For a BFF requesting assurance or freshness, pin `acr_values` and `max_age` in
`extraParams`. They are forbidden in `forwardedParams`, case-insensitively,
because browser-chosen values could weaken the server's requirements. With
`max_age` pinned, `/auth/callback` also checks the ID token's `auth_time`, as
OpenID Connect Core §3.1.3.7 asks of a relying party. It refuses a token whose
`auth_time` is missing, more than 60 seconds in the future, or older than
`max_age` plus 60 seconds, which allows for clock skew between the BFF and the
server. `max_age=0` means `prompt=login`, so the sign-in must fall within the
pending request's ten-minute lifetime: `auth_time` may be at most ten minutes
plus the 60 seconds old. A token response without an ID token is not checked, unless
`forwardedParams` names `scope`; then the browser could leave out `openid` to
skip the check, so a missing ID token is refused as well. A refusal reaches
`onCallbackError` as `login_required`.

These checks follow the sign-in, not the instance that finishes it.
`/auth/login` records the `max_age` it sent, and whether it forwarded `scope`,
on the pending authorization request (`AuthRequestRecord.maxAgeSeconds` and
`scopeForwarded`), and `/auth/callback` checks against that record. A second
`HonoBff` that serves only a step-up login with `max_age` pinned is enforced by
the main instance's callback, and an instance that pins `max_age` leaves
sign-ins that carried none unchecked. A record without these fields was
written by an earlier release, or kept by an `AuthRequestStorage` that drops
fields it does not know. It is checked against the callback instance's own
`extraParams` and `forwardedParams`, as before. The callback refuses a recorded
`maxAgeSeconds` with `login_required` unless it is `null` or a non-negative
integer. Any `scopeForwarded` value other than `false` counts as forwarded.
`storedAuthRequestRecord` keeps the stored key `maxAge`. Use
`restoreAuthRequestRecord` when reading that record.

### Honor `prompt`, `max_age` and `acr_values`

The authorize endpoint validates the OpenID Connect authentication controls once
the redirect URI is verified, and hands them to `authenticateUser` as a second
argument, an `AuthenticationRequest` with `prompt`, optional `maxAgeSeconds`
and `acrValues`. A repeated parameter, an unsupported `prompt` value, `none`
combined with another value, or a `max_age` that is not a non-negative integer
is refused with `invalid_request`. A parameter sent without a value counts as
omitted.

The server enforces what it can check, so a client is never handed a code that
contradicts what it asked for:

| Control          | What the server does                                                                                                                                       |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `prompt=none`    | A `Response` from `authenticateUser` becomes a `login_required` redirect, and one from `handleConsent` becomes `consent_required`. No page reaches the browser. |
| `prompt=login`   | Issues a code only when `authenticateUser` returns `reauthenticated: true`, and otherwise redirects with `login_required`.                                 |
| `max_age`        | Requires `authenticationContext.auth_time`, no more than a minute in the future. Issues a code only when it is at most `max_age` seconds old, even after a re-authentication. |
| `max_age=0`      | Treated as `prompt=login`, as OIDC Core specifies.                                                                                                         |
| `prompt=consent` | Calls `handleConsent` even for an authorized scope. With no handler, it answers `consent_required`.                                                        |
| `acr_values`     | Passes the preferences through. The ID token's `acr` is the one `authenticationContext` reports.                                                           |

The server cannot show a login page itself, so `authenticateUser` does the
re-authentication. Check the session against the request with
`satisfiesAuthenticationRequest`, the same check the server applies, and send
the user to sign in when it fails. Report `reauthenticated: true` only when the
user signed in again for this authorization request. A session that merely
exists, or one that signed in for a different request, does not count. One way
to know is to have your login route record, on the session it creates, the
authorize URL it returns to, and compare it on the way back. Bound the match in
time as well: the recorded URL stays on the session, so a client that sends the
same authorize URL again would otherwise count as re-authenticated for as long
as the session lives. The `app-with-own-auth` example and the `react-router`
template both work this way.

```ts
import type { Context } from "hono";
import type { HonoAuthenticateUserFn } from "@udibo/oauth2/hono/authorization-server";
import {
  type Client,
  satisfiesAuthenticationRequest,
} from "@udibo/oauth2/server";

interface AppUser {
  id: string;
}

interface AppSession {
  user: AppUser;
  authTime: number;
  acr?: string;
  signedInFor?: string;
}

declare function readSession(c: Context): Promise<AppSession | undefined>;

const authenticateUser: HonoAuthenticateUserFn<{ client: Client; user: AppUser }> = async (
  c,
  authentication,
) => {
  const { pathname, search } = new URL(c.req.url);
  const returnTo = `${pathname}${search}`;
  const login = c.redirect(`/login?return_to=${encodeURIComponent(returnTo)}`);
  const session = await readSession(c);
  if (!session) return login;
  const result = {
    user: session.user,
    authenticationContext: { auth_time: session.authTime, acr: session.acr },
    reauthenticated:
      session.signedInFor === returnTo &&
      Math.floor(Date.now() / 1000) - session.authTime <= 600,
  };
  if (
    authentication &&
    !satisfiesAuthenticationRequest(authentication, result, Date.now())
  ) {
    return login;
  }
  return result;
};
```

Under `prompt=none` the same code needs no special case: the server turns the
login redirect into `login_required`. Throw `InteractionRequiredError` or
`AccountSelectionRequiredError` from either callback when some other screen
would be needed, and the server redirects with that code.

Use `acrValues` to choose how to sign the user in, for example offering a
second factor when one is requested. `acr_values` is a preference, so the server
never refuses a sign-in for missing it. Report the `acr` the sign-in achieved,
never the requested one. Set `acrValuesSupported` to advertise the values you
can achieve.

The server enforces `none`, `login` and `consent`. To accept `select_account`,
`create` or another value, list it in `promptValuesSupported` along with the
enforced values you keep. The server passes it through to `authenticateUser`
but cannot check that you honored it. Any value not listed is refused with
`invalid_request`.

## Where to go next

- [Protect an API](./protect-an-api.md) — the consumer side of the tokens you
  now issue. The same `HonoAuthorizationServer` instance also exposes
  `protect()` / `requireScope()`, so one process can issue tokens and guard its
  own API routes.
- [Deploy your application](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md) — configuration inventory,
  the stores you provision and their retention, TLS and proxy assumptions,
  security headers, and the [hardening checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md).
- [Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md) — the signing algorithms, the
  introspection field subset, no dynamic client registration, no provider-side
  logout-token emission, and the other honest walls.
- [Protect an API](./protect-an-api.md#what-failures-look-like-on-the-wire)
  covers the error format of protected-resource refusals
  (`errorFormat: "problem-details"`), and
  [testing](testing.md) covers `createMemoryAuthorizationServer`.
