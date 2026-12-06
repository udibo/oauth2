# Upgrade to the cross-language standard

This release moves `@udibo/oauth2` onto the API standard that every language
port shares (the repository's `PORTING.md`). It breaks the TypeScript API in
one release so later releases do not have to. Most of the change is
mechanical, and a codemod does that part.

## 1. Run the codemod before upgrading

Run it on your source while the old version is still installed, so you can
review the diff on its own:

```sh
node node_modules/@udibo/oauth2/codemods/migrate-to-standard.mjs --dry-run src
node node_modules/@udibo/oauth2/codemods/migrate-to-standard.mjs src
```

In a checkout of this repository, the script is
`typescript/codemods/migrate-to-standard.mjs`. It needs no dependencies and
rewrites only files that import from `@udibo/oauth2`. Run your formatter
afterwards, since the rewritten type arguments can make lines longer.

The codemod does the following:

- **Renames exports.** It renames these exports and every use of them, and keeps
  your local name with `as` where the new name is already taken in the file:
  - `ClientInterface` becomes `Client`
  - `UserInterface` becomes `User`
  - `TokenReaderInterface` becomes `TokenReader`
  - `ClientServiceInterface` becomes `ClientService`
  - `UserServiceInterface` becomes `UserService`
  - `AuthorizationCodeServiceInterface` becomes `AuthorizationCodeService`
  - `DeviceAuthorizationServiceInterface` becomes `DeviceAuthorizationService`
  - `OAuth2ClientInterface` becomes `OAuth2Client`
  - `BasicScope` and `ScopeInterface` both become `Scope`
- **Collapses type arguments.** It turns client, user and scope type arguments
  into one object and drops the scope argument. For example,
  `Token<AppClient, AppUser, BasicScope>` becomes
  `Token<{ client: AppClient; user: AppUser }>`, and
  `new MemoryTokenStore<AppClient, AppUser>()` becomes
  `new MemoryTokenStore<{ client: AppClient; user: AppUser }>()`. A type that
  only ever involved the client, such as `HandleConsentFn<AppClient>`, keeps
  that one argument.
- **Rewrites scope set operations.**
  - `BasicScope.union(a, b)` becomes `a.union(b)`, and likewise for
    `intersection`.
  - `BasicScope.from(a)` becomes `a`.
  - `scope.has(new BasicScope("read"))` becomes `scope.has("read")`.
  - A `has` of a scope with several tokens becomes `isSupersetOf`.

Then upgrade the package and run the type checker. Anything left is something
the codemod could not rewrite safely.

## 2. Fix what the type checker reports

**Scope is immutable.**
`add`, `remove` and `clear` no longer exist. Build a new value instead, for
example `scope = scope.union(new Scope("write"))` or
`scope.difference(other)`.

**`has` takes one token.**
`scope.has(otherScope)` no longer compiles. Use `scope.isSupersetOf(otherScope)`
for "has all of these", or `scope.has("read")` for one token.

**No pluggable scope type.**
`ScopeConstructor` and the `Scope` option on servers and grants are gone. Parse
with `new Scope(text)`, or `Scope.fromTokens(tokens)` for a list. A malformed
scope string throws `ScopeSyntaxError`; at a request's `scope` parameter the
server answers `invalid_scope`.

**`require({ scope })` takes a `Scope`.**
`RequireConditions.scope` is a `Scope` instead of a string array:
`resourceServer.require({ scope: new Scope("read write") })`.

## 3. Behavior changes to review

**Errors the client raised are no longer relayed.**
`DirectClient` and `BffClient` mark every OAuth2 error they raise as upstream.
That includes an error response from another server, and an error the client
raised about that exchange, such as a malformed response or a timeout.
`isUpstreamOAuth2Error(error)` tells you whether an error is marked.

When application code lets such an error reach a server endpoint, the endpoint
now answers `server_error` and keeps the original as the unexposed `cause`.
Before, a foreign `4xx` such as `invalid_client` passed through to your own
caller. If you meant to answer with a specific error, catch the upstream error
and throw your own, for example
`throw new InvalidGrantError("upstream refused")`.

**Scope requirements have fixed edges.**
An empty requirement is always met, and an absent or empty grant never meets a
non-empty one. Between those, `ResourceServer`'s new `scopeSatisfies` option
can let one scope imply another, such as `repo` implying `repo:read`. Without
it, the check is set containment.

**Grant types are checked for syntax.**
A `grant_type` must be non-empty visible ASCII. An extra grant with any other
grant type is refused when the server is constructed, and the token endpoint
answers `unsupported_grant_type` for a malformed value, as it already did for
an unknown one.

## 4. Optional: pass services directly

A server that uses the same services for every request no longer needs a
constant `resolve`:

```ts
import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import type { Client, TokenReader, User } from "@udibo/oauth2/server";
import {
  type AuthorizationServerServices,
  ClientCredentialsGrant,
} from "@udibo/oauth2/server/authorization";

type App = { client: Client; user: User };
declare const tokenReader: TokenReader<App>;
declare const services: AuthorizationServerServices<App>;

const resourceServer = new HonoResourceServer({
  services: { tokenService: tokenReader },
});

const authServer = new HonoAuthorizationServer<App>({
  services,
  issuer: "https://auth.example.com",
  grants: { clientCredentials: new ClientCredentialsGrant() },
});
```

`resolve` still works, for a server that picks its services per request. Give
one or the other: a server given both, or neither, throws a `TypeError` at
construction. With `resolve`, the issuer, endpoint URLs and `origin` come from
its result, never from the options beside it.

## Fixed in this release

`TokenExchangeGrant` used to compare actor claims by key order. A store that
reorders JSON keys, as Postgres `jsonb` does, made exchanging an
already-delegated token fail with `server_error`. It now compares the claims
structurally.
