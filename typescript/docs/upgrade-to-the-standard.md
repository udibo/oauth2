# Upgrade to the cross-language standard

This release moves `@udibo/oauth2` onto the API standard that every language
port shares (the repository's `PORTING.md`). It breaks the TypeScript API in
one release so later releases do not have to. Most of the change is
mechanical, and a codemod does that part.

## 1. Upgrade, then run the codemod

The codemod ships in the package from 0.104.0 on, so upgrade first, commit or
stash your work so you can review the diff on its own, then run it:

```sh
npm install @udibo/oauth2@^0.104.0
node node_modules/@udibo/oauth2/codemods/migrate-to-standard.mjs --dry-run src
node node_modules/@udibo/oauth2/codemods/migrate-to-standard.mjs src
```

It works the same under pnpm and Yarn, whose `node_modules` entries are
symbolic links. With Deno or JSR there is no `node_modules`; install the npm
package once into a scratch folder and run the script from there:

```sh
npm install --no-save --prefix /tmp/oauth2-codemod @udibo/oauth2@^0.104.0
node /tmp/oauth2-codemod/node_modules/@udibo/oauth2/codemods/migrate-to-standard.mjs src
```

In a checkout of this repository, the script is
`typescript/codemods/migrate-to-standard.mjs`. It needs no dependencies and
rewrites only `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs` and `.cjs`
files that import from `@udibo/oauth2`. Running it a second time changes
nothing more. Run your formatter afterwards, since the rewritten type
arguments can make lines longer.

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
  - Any other `has(new BasicScope(x))` becomes `isSupersetOf(new Scope(x))`,
    which keeps its meaning for a value with several tokens.
- **Keeps object keys.** `{ BasicScope: 1 }` keeps its key, and a shorthand
  `{ BasicScope }` becomes `{ BasicScope: Scope }`.
- **Keeps your types.** A type argument you wrote stays exactly as written,
  even when it is your own `User` or `Client` with the same name as the
  library's. The codemod adds the library's `Client` or `User` only where it
  fills in a type argument you had left to its default. If that name is
  already taken in the file, it imports the library's type as
  `OAuth2AppClient` or `OAuth2AppUser`.

Use the codemod from 0.104.1 or later. The copy in 0.104.0 replaced an
application's own `User` or `Client` type argument with the library's type,
and when a file's last `@udibo/oauth2` import spanned several lines it added
an import line inside that import. If you ran 0.104.0, search for
`OAuth2AppUser` and `OAuth2AppClient`: put your own type back wherever you
had passed one, and move any `import type` line that landed inside another
import.

It does not rewrite:

- a namespace import (`import * as oauth2 from "@udibo/oauth2/server"`); it
  prints a note, and you rename the members by hand;
- an `import("@udibo/oauth2/server").ClientInterface` type;
- code inside template literals;
- files that reach the library's names only through your own re-exports (a
  barrel file). Run it on the barrel as well, then fix the files that import
  from the barrel by hand.

Then run the type checker. Anything left is something the codemod could not
rewrite safely.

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

**A malformed scope string in your own code is a `server_error`.**
`new BasicScope(text)` threw `InvalidScopeError`, answered `400
invalid_scope`. `new Scope(text)` throws `ScopeSyntaxError`, a plain
`SyntaxError`, which an endpoint answers `500 server_error`. The server's own
parsing of a request's `scope` parameter still answers `invalid_scope`. Where
your code parses text a caller sent, catch `ScopeSyntaxError` and throw
`InvalidScopeError` yourself. A stored scope string that is not valid RFC 6749
syntax is now a `server_error` when it is read back.

**Errors without an OAuth2 code are unchanged.** An endpoint answers anything
that is not an OAuth2 error with `server_error`, as 0.103 did. That includes
an `HttpError` with a `4xx` status but no `error` extension. An OAuth2 error
your own code constructs, such as `new InvalidGrantError()`, is still answered
as itself.

**A cancelled request propagates.** When a store, hook or policy rejects with
an `AbortError`, the endpoint method now rejects with that same error instead
of answering `server_error`, so your framework sees a cancellation rather than
a failure. A `TimeoutError` is still answered `server_error`.
`DirectClient.pollDeviceToken` now rejects with the signal's reason when its
`signal` aborts, instead of `AccessDeniedError`.

**`Scope.has` checks its argument.** `has` throws a `TypeError` when given
anything other than a string, such as a `Scope`. A string holding several
tokens is never held; use `isSupersetOf` for a set.

**Missing services are reported at construction.** With the `services`
option, an `AuthorizationServer` whose grants need a service that `services`
does not provide throws a `TypeError` when it is constructed. With `resolve`,
the check still runs on each request and answers `server_error`.

**`scopeSatisfies` applies to an authorization server's resource server.**
`AuthorizationServer` accepted the option and ignored it. It now passes it to
`server.resourceServer`. The UserInfo endpoint's `openid` check stays exact.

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
