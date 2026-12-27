# Porting conventions

Every implementation in this repository, and every future one, gives the same
protocol behavior through an API that reads as native to its language. The
shared [`spec/`](spec/) and [`conformance/`](conformance/) suites pin the
behavior. This guide pins the API shape: which decisions are shared, and how
each language expresses them. Each language's own guide
([`rust/PORTING.md`](rust/PORTING.md), [`go/PORTING.md`](go/PORTING.md), and
for TypeScript the divergences table in
[`typescript/CONTRIBUTING.md`](typescript/CONTRIBUTING.md)) adds
its patterns and traps and must not contradict this one, except through a
ledgered divergence (rule 26). Where existing code predates a rule, the gap is
tracked in [#490](https://github.com/udibo/oauth2/issues/490) until it is
changed.

Rules are numbered for citation. A number is never reused or renumbered; a
withdrawn rule keeps its number and says so.

## Shared, and native

| Shared across languages | Native to each language |
| --- | --- |
| Concept names (`AuthorizationServer`, `TokenStore`, `ResourcePolicy`) | Casing, and how an interface is marked |
| Error codes, statuses, descriptions and the wire output ([`spec/errors.yaml`](spec/errors.yaml)) | How an error travels: exceptions, `Result`, error values |
| Defaults, limits and lifetimes ([`spec/defaults.yaml`](spec/defaults.yaml)) | How options are passed: options object, builder, struct, keyword arguments |
| Store semantics, proven by the contract suites | Async, cancellation, time and resource-lifetime idioms |
| Text, number and scope rules (rules 10 and 15) | String, integer and collection types |

## Names

1. **An interface takes the plain concept name.** `Client`, `User`,
   `TokenStore`, `PasswordHasher`. No `Interface`, `Like`, `Impl` or `Base`
   suffix, because the name says what the thing is for, not how the type
   system models it. A shipped implementation that would take the
   same name gets a `Default` prefix (`DefaultRateLimiter` implements
   `RateLimiter`); one with a more specific concept keeps that name
   (`MemoryTokenStore`, `PasswordIdentityService`).
2. **Each language marks interfaces by its own convention, and only by its
   own:**

   | Language | Interface naming |
   | --- | --- |
   | TypeScript, Rust, Java, Kotlin | Plain name (`TokenStore`); no `I` prefix in Java |
   | C# | `I` prefix (`ITokenStore`) |
   | PHP | `Interface` suffix, as PSR and Symfony do (`TokenStoreInterface`) |
   | Go | Plain name; a one-method interface takes an `-er` name where one reads naturally (`TokenReader`, `PasswordHasher`) |
   | Python | A `typing.Protocol` with the plain name; never an `ABC` the application must inherit |
   | Swift | Plain protocol name; `Protocol` suffix only to resolve a clash with a concrete type of the same name |
   | Ruby | No interfaces: a documented duck type (a module listing the methods) proven by the contract kit |
   | Elixir | A behaviour with `@callback`s, in a module such as `UdiboOAuth2.TokenStore` |

3. **A collision with an application's own names is resolved by the
   language's namespace or an import alias, not by renaming the concept.**
   Applications often have their own `Client` and `User` types:

   | Language | An application's `Client` implementing ours |
   | --- | --- |
   | TypeScript | `import type * as oauth2 from "@udibo/oauth2/models";` then `class Client implements oauth2.Client`, or `import type { Client as OAuth2Client }` |
   | Rust | `impl udibo_oauth2::models::Client for Client`, or `use udibo_oauth2::models::Client as OAuth2Client` |
   | Go | `oauth2.Client` is always package-qualified |
   | Python | `oauth2.Client` (a `Protocol`, satisfied without inheriting) |
   | C# | `class Client : IClient` |
   | PHP | `final class Client implements ClientInterface` |

   Documentation samples use the namespace form. A rename never introduces a
   name that shadows another export of the same package or module.
4. **A built-in implementation is named for what distinguishes it:**
   `JwksTokenReader`, `DefaultTokenPolicy`. In-memory implementations and
   test doubles are `Memory*` or `Fake*`, and live in the testing package
   when they are only for tests. Framework adapters live in a module named
   for the framework and drop the framework prefix where the module already
   says it.

## Application types and generics

5. **An application names its model types once, and does not have to write
   them when they can be inferred.** Where a library type needs the
   application's client and user types:

   | Language kind | Form |
   | --- | --- |
   | Associated types (Rust, Swift) | One trait: `impl OAuth2Types for App { type Client = MyClient; type User = MyUser; }`, then `AuthorizationServer<App, R>` |
   | Structural generics (TypeScript) | One object type parameter, `{ client: MyClient; user: MyUser }`, inferred from the services and grants passed; writing it is optional. A type that involves only one of the two (a client store, a user store) keeps that one parameter. The typed grant slots and the compile-time check that each grant's services are present (PR 439) survive the change. |
   | Nominal generics (C#, Java, Kotlin, Go) | Type parameters, `T`-prefixed in C#, Java and Kotlin (`AuthorizationServer<TClient, TUser>`). Go uses type parameters (`Server[C Client, U User]`) where they let hooks be checked at compile time; its own guide decides where interface values suffice. |
   | Type-checker generics (Python, PHP) | `Generic` and `Protocol` parameters checked by mypy and pyright; `@template` for PHPStan and Psalm |
   | None (Ruby, Elixir) | Duck types and behaviours |

   Downcasting from an interface value is the fallback only where the
   language has no generics its common tooling checks. Library code inside a
   generic type refers to its parameter, never a bare concept name, so
   `Client` stays free for the interface (rule 1).
6. **A construction-time check of a security-relevant invariant stays, even
   where the type system also checks it.** A grant that needs a refresh-token
   store says so in its type where the language can express it, and the
   server still verifies at construction that each slotted grant has its
   services, because explicit type arguments, casts and dynamic languages
   bypass the compile-time check.

## Errors

7. **One error type carries the OAuth error code as data**, with the status,
   description, URI and response headers from `spec/errors.yaml`. Every
   endpoint renders it in one place, through `@udibo/http-error` or that
   language's port of it, so the output is the same everywhere. The token,
   revocation, introspection and device endpoints answer in the RFC 6749 JSON
   form; the resource server and UserInfo may answer as Problem Details. An
   error with status 500 or above never exposes its description.
8. **Code the application writes returns its language's normal errors, and
   the library converts them at the boundary.** A store, hook or callback
   raises, throws or returns what its database or service gave it. At the
   endpoint boundary the library looks only at the outermost error value,
   never through `cause`, `source`, `%w` or an inner exception:
   1. A **local OAuth error**, one the application or the library
      constructed for this response, is answered as itself, with its headers
      filtered to those `spec/errors.yaml` lists for its code.
   2. An **upstream OAuth error**, one the library's own client raised,
      is a distinct type or carries an upstream mark, and is answered as
      `server_error`. That covers both an error another server reported (an
      error response from an issuer, token endpoint or introspection
      endpoint, or an authorization callback's `error`) and one the client
      raised itself about that exchange (a malformed response, an issuer or
      state mismatch, a refused address, a timeout): either way it describes
      our exchange with the upstream, not the caller's request. Every OAuth
      error the client module builds goes through one constructor that sets
      the mark. Its code, description, URI and headers are never relayed to
      the caller; it is kept as the unexposed cause, and since that cause can
      hold text the upstream chose, logs treat it as untrusted. A library
      route that answers from a client error itself (a BFF callback) answers
      a fixed, library-chosen outcome, never the upstream's description,
      URI or headers.
   3. **Cancellation** of the request (an aborted signal, a dropped future,
      `context.Canceled`, `OperationCanceledException`) is not an error
      response: it propagates as cancellation, is not logged as a failure,
      and leaves store state as the contract suites pin.
   4. **Anything else**, including a plain HTTP error that carries no OAuth
      code, is answered as `server_error`, with the original kept as the
      unexposed cause for logs (rule 25).

   Two narrower rules take precedence where they apply.
   [`spec/exchange.yaml`](spec/exchange.yaml) decides what a code or device
   exchange does with a store's error: a local OAuth error below 500 refuses
   and spends the code, and anything else is a failure that saves nothing.
   And at endpoints whose answer the spec fixes, an application error never
   changes that answer: client authentication (always `invalid_client`,
   never revealing whether the client exists), the token endpoint's answer
   for unknown, expired or replayed codes and refresh tokens
   (`invalid_grant`), introspection (`active: false` for any token it cannot
   vouch for), revocation (`200` whether or not the token existed), and the
   authorization endpoint before the redirect URI is validated (never
   redirects). There, an application's local OAuth error below 500 gives the
   fixed answer, and anything else is `server_error`. Each of these cases has
   a shared contract or scenario case (#490).

   Two kinds of hook need a word. A hook that picks the services for a
   request (a tenant resolver) converts like any other: an unknown tenant is
   a local OAuth error the application constructs (a `404`, say), a plain
   failure is `server_error`, and the library never falls back to default
   services. A hook that only reports a change already committed (code
   reuse, refresh token reuse, rotated-out revocation, a token exchange
   audit) cannot change the answer: its failure is logged, and the response
   is the one the committed change gives.

   Work that can fail runs before the store call that commits a token, so a
   failure there commits nothing and the credential the client presented
   stays usable. The commit point is the code exchange
   (`exchangeCode`), the device code exchange (`exchangeDeviceCode`), the
   refresh rotation (`rotate`) and, for the other grants, the save. The ID
   token is built there, through the token request's pre-commit hook
   (`prepareResponse`), and answered only when the token the grant returns
   has the client, user, scope, nonce and authentication context it was
   built from; otherwise it is rebuilt from the returned token. Hooks
   called there (user claims) must be free of side effects, since the
   request can still be refused at the commit (`spec/exchange.yaml`).

   | Language | Application code writes | The library |
   | --- | --- | --- |
   | TypeScript | `throw error` (anything) | `toOAuth2Error` at the boundary; an upstream error (one the library's client raised) is answered as `server_error` |
   | Rust | `?` on any `std::error::Error`. Store, hook and policy traits return `ServiceError`: a boxed error with a blanket `From<E: Error>` that does not itself implement `Error`, as `anyhow::Error` does, so `OAuth2Error` converts in like any other error. | downcasts the outermost box to `OAuth2Error`; an `OAuth2Error` the library's client raised carries an upstream mark (`is_upstream`) and is answered as `server_error` |
   | Go | `return err` | checks the returned value's own type, not `errors.As`. `spec/exchange.yaml` currently lets Go look through wrapping when classifying a store's exchange error; #490 settles that exception. |
   | Python, PHP, Java, Ruby | raise or throw | catch at the handler and inspect the caught exception, not its cause |
   | C# | throw any exception | inspect only the caught exception. Never unwrap `InnerException` or search an `AggregateException`. Propagate `OperationCanceledException` for the request's own cancelled token. Answer the client's sealed `UpstreamOAuth2Exception` as `server_error`. |

9. **A per-code convenience is optional and native.** TypeScript's
   `InvalidGrantError` constructors and exception subclasses in Python, Java,
   C# and Ruby are fine. They carry no behavior: `instanceof
   InvalidGrantError` and the code `invalid_grant` always agree, and matching
   on the code is always possible too.

   C# follows the .NET `Exception` suffix convention. `OAuth2Exception`
   derives from `HttpErrorException` and carries the code. A convenience
   subclass such as `InvalidGrantException` adds no behavior.

## Values

10. **A scope is a concrete, immutable value**, not a type parameter: an
    ordered set of RFC 6749 scope tokens with parse, format, contains, union,
    intersection and equality. Operations return a new scope.
    - Tokens compare exactly and case-sensitively. Parsing drops duplicates
      and keeps first-seen order; formatting joins with one space in that
      order. [`conformance/vectors/scope.json`](conformance/vectors/scope.json)
      is the shared test.
    - "Contains" is exact set containment. Refresh and token-exchange
      narrowing, and the reuse of stored consent, use it and nothing else.
    - The empty scope and an absent scope are different values (rule 12).
    - A fixed vocabulary is enforced in `TokenPolicy`'s accepted-scope
      decision. A hierarchy (`repo` implies `repo:read`) is implemented by
      expanding the scope there, at issuance. The resource server's scope
      requirement takes an optional satisfaction predicate (granted scope,
      required scope), which defaults to containment, so an API can honor a
      hierarchy without changing tokens.
11. **A closed set of protocol values is an enum with an open case** where the
    language has enums: grant types, response types, token type hints, and
    error codes as read from the wire. The open case keeps extension values
    (such as `urn:` grant types) and compares by exact string. A known value
    is always parsed to its named case and never kept in the open case, so
    an "is this grant allowed" check cannot be bypassed by spelling. An
    unknown value is refused or treated as the least permissive choice,
    never the most. Values the library produces are closed: the server emits
    only error codes listed in `spec/errors.yaml`.
12. **Where "absent" and "null" mean different things, each language uses a
    named three-state form**, never a nested optional: an enum in Rust, a
    small struct or sentinel in Go and Python, a wrapper in C# and Java.
    TypeScript's `undefined` versus `null` is native and stays. A JSON member
    present with `null` is preserved on the wire. The fields are listed in
    [`spec/presence.yaml`](spec/presence.yaml); every other optional field
    treats `null` as absent.
13. **Durations and instants use the language's time types, and every
    component that reads the time takes an injected clock.** Field names say
    the unit where the type does not. Expiry follows
    [`spec/expiry.yaml`](spec/expiry.yaml). Timeouts and rate-limit windows
    use a monotonic clock; token and record times use wall time. A store
    never uses its own clock (a database's `now()`) for an expiry decision
    the library makes: the library passes the time in.
    C# injects the standard `TimeProvider` so the same clock supplies wall
    time through `GetUtcNow()` and monotonic timestamps through
    `GetTimestamp()`. The testing package supplies `ManualClock : TimeProvider`.
14. **Secrets are wrapped.** Client secrets, authorization and device codes,
    access and refresh tokens, PKCE verifiers, private keys, one-time codes,
    TOTP secrets, recovery codes and session identifiers are held in a type
    whose debug, log, `toString`, `inspect` and `__repr__` output is a
    placeholder, read only through an explicit `expose()` or the language's
    equivalent. Generic JSON output is a placeholder or an error. Where a
    typed serializer builds wire bodies (Rust serde), it may write the value,
    and the type's docs say so. Models hold the wrapped type; lookup keys a
    caller presents stay plain strings. The placeholder `[REDACTED]` is never
    a valid secret: the library refuses it as a presented credential before
    any store lookup, the type refuses to wrap it where wrapping can fail,
    and the store contract suites check that a lookup by it finds nothing.
    Comparing a secret is the library's job, in constant time; a wrapped
    secret offers no other equality. A credential check never accepts an
    empty stored or presented secret; a port whose zero value cannot tell
    an absent secret from an empty one makes its equality false for empty
    secrets and ledgers it, since an equality that must stay reflexive
    (Rust `Eq`) cannot.
    Overriding the obvious string methods does not meet this rule alone:
    each port tests how its default printing, reflection, database drivers
    and binary or text encoders treat the type (a struct printed by
    reflection, a field passed to a SQL driver, a value put in a generic map
    for a wire body) and makes each one print the placeholder or fail.

## Text and numbers

15. **The spec, not JavaScript, defines text and number rules.** Each rule
    names its unit and set: length in code points, UTF-16 units or bytes; the
    whitespace set a trim removes; integer ranges; base64 and
    percent-decoding leniency; case folding. Every implementation, TypeScript
    included, implements the named rule rather than emulating another
    language's standard library. The text rules are in
    [`spec/text.yaml`](spec/text.yaml) and replayed by
    [`conformance/vectors/text.json`](conformance/vectors/text.json); where
    no rule is written yet, the TypeScript behavior pinned by the shared
    vectors is the rule, and no port changes it on its own. Rules already
    decided:
    - JSON numbers are exact I-JSON integers; larger values travel as
      decimal strings, never rounded (`@udibo/http-error`).
    - Response bodies are strict UTF-8 with one optional leading BOM; a body
      that is not gets the unexposed fallback (`@udibo/http-error`).
    - Repeated headers are an ordered list; `Set-Cookie` is never joined.
    - Basic authentication follows
      [`conformance/vectors/basic-auth.json`](conformance/vectors/basic-auth.json).
    - Falsy-looking strings, such as the scope `"0"`, are ordinary values.

## Configuration, HTTP and lifetimes

16. **Options use the native form:** an options object in TypeScript, a
    builder in Rust and Java, a struct with zero-value defaults or functional
    options in Go, keyword arguments in Python, an options class in C#. A
    server that serves one tenant can be given its services directly; a
    per-request resolver is the option for multi-tenant servers. Giving both
    is refused at construction, and the checks of rule 6 apply to either.
17. **The core takes the language's standard HTTP types and no web
    framework:** `Request` and `Response` in TypeScript, `http` in Rust,
    `net/http` in Go, PSR-7 and PSR-15 in PHP. In C# the core takes an
    `HttpRequestMessage` and returns an `HttpResponseMessage` from
    `System.Net.Http`, so an `HttpMessageHandler` can exercise it in process.
    The ASP.NET Core adapter maps requests and responses to and from
    `HttpContext`.
    Where the language has no standard request type (Python, Ruby, Java,
    Elixir), the core defines a small immutable request and response value,
    and each framework adapter (ASGI, Rack, servlet or reactive, Plug)
    converts to it.
    An adapter that passes the inbound host to a handler or resolver answers
    one whose name ends in a dot with a 400 (`invalid_request` where the
    response is an OAuth error), so a host has one spelling. Middleware that
    only attaches a session's token may leave the check to the handler behind
    it when it calls no resolver, and Ruby builds every request URL from a
    configured origin instead.
18. **Async and cancellation are native:** promises and `AbortSignal`,
    futures dropped to cancel, `context.Context` first, `CancellationToken`.
    A language whose mainstream is synchronous (PHP, Ruby, blocking Java) gets
    a synchronous API; a package never offers both. The core never starts a
    background task or picks a runtime: JWKS and discovery refreshes happen
    within a caller's request. A shared in-flight load is not cancelled when
    one waiting caller cancels. Timeouts are named options with defaults from
    `spec/defaults.yaml`.
19. **Handles end the native way.** A subscription or lease is released by
    `unsubscribe()` in TypeScript; by drop in Rust, with `#[must_use]` and an
    explicit `detach()` to keep it; by a context manager in Python;
    `IDisposable` in C#; `AutoCloseable` in Java; `Closeable.use` in Kotlin;
    cancellation or `deinit` in Swift; a block form in Ruby; a returned
    `stop func()` in Go.

### Local development for browser sign-in

Reserve one opt-in name for the loopback-only behavior in
[#1757](https://github.com/udibo/oauth2/issues/1757). This records the
contract for implementations. It does not announce availability.

| Languages | Boolean option, off by default |
| --- | --- |
| TypeScript, Java, PHP | `localDevelopment` |
| C#, Go | `LocalDevelopment` |
| Python, Ruby, Rust | `local_development` |

Keep the existing individual options and defaults. Before listening, check
every configured address, including the bind address, origin, issuer,
callback, explicit endpoints, key URLs, APIs and proxy destinations. Accept
only HTTP or HTTPS URLs whose raw host is `127.0.0.1` or
`[::1]`. Inspect the authority before parsing can normalize an alternate
address. Reject user information, malformed URLs, wildcard binds and other
names, even names resolving to loopback. Pin connections to loopback.
Apply these checks before every
dynamic request, including discovery results and redirect hops. Reject
transports or dynamic settings that cannot enforce them.

Refuse startup in framework production mode. For localhost report
`Use 127.0.0.1 or [::1] instead of localhost for local development.`
Name the offending option and the allowed hosts in startup errors. Never
include credentials. Warn once at startup that local HTTP and local cookies
are enabled. Allow non-Secure pending and session cookies only on local
HTTP. Keep Secure on HTTPS. Preserve HttpOnly, SameSite, binding, CSRF,
issuer, audience, state, PKCE and redirect checks. An invalid configuration
must fail before use.

## Tests

20. **The contract kit runs in the language's own test framework** and is
    published, so applications test their own stores. Each shared case is
    one test, tagged with its contract id, with a fixture or factory that
    builds fresh stores and independent handles to them, and runs its race
    cases as concurrent tasks. The coverage check compares the tags with
    `conformance/contracts/` and that language's `untested` list.

    Identity behaviour is tested once, in `conformance/identity-scenarios/`,
    through each language's identity harness (`conformance/HARNESS.md`,
    _Identity harness control API_). A port writes the harness and keeps in
    its own tests only what the scenarios cannot reach:

    - Secret redaction on every default print, format, log, reflection and
      serialise path the language has.
    - Error identity and wrapping: the language's error type, its cause
      chain, and matching on codes.
    - Type and builder errors: a configuration the compiler or constructor
      must refuse.
    - Cancellation and timeouts through the language's own mechanism.
    - Concurrency under the language's race tooling, beyond the scenarios'
      `parallel` steps.
    - Real elapsed time for the failed-sign-in floor; the scenarios see only
      what the injected sleeper was asked for.

    A port's coverage job runs the identity suite against its harness
    in-process, so the scenarios count toward its floors.
    [`conformance/identity-migration.md`](conformance/identity-migration.md)
    lists each per-language test deleted because a scenario carries it.

    Every port's identity service takes an injectable sleeper for the
    failed-sign-in floor, defaulting to a real timer where the language has
    one, and measures the time already spent in real monotonic time, never
    the injected clock (`spec/identity.yaml`, `failed-sign-in-floor-real-time`).
    Identity error codes and their statuses come from `spec/identity.yaml`.

## Packaging, release and operations

21. **Versions.** Every package stays below 1.0 until its API follows this
    guide and it meets the conformance bar (rule 27); the packages then go to
    1.0 together. After 1.0 each language follows its registry's semantic
    versioning on its own. A `spec/` change that changes wire behavior is
    released in every language in the same window, as a breaking or minor
    release by each language's rules.
22. **Package names.** `@udibo/oauth2` on npm and JSR, the `udibo-oauth2*`
    crates, the Go module `github.com/udibo/oauth2/go`, and `udibo/oauth2` or
    `udibo-oauth2` on Packagist, PyPI, Maven and RubyGems. Framework
    adapters and the testing kit are separate packages, or optional features
    where the registry handles those well. `http-error` is always its own
    package.

    C# uses dotted NuGet IDs that match the namespaces and share the
    `Udibo` package prefix. The packages are `Udibo.HttpError`,
    `Udibo.HttpError.AspNetCore`, `Udibo.OAuth2`, `Udibo.OAuth2.Identity`,
    `Udibo.OAuth2.AspNetCore`, `Udibo.OAuth2.Testing` and `Udibo.OAuth2.Cli`
    (the `udibo-oauth2` .NET tool). Both repositories use `csharp/` and
    release tags of the form `csharp/vX.Y.Z`.
23. **Crypto.** Algorithms come from an allow-list, never from a token header
    alone; the signing set and the verify-only set are shared
    ([`conformance/vectors/jws.json`](conformance/vectors/jws.json)). Which
    crypto backend a language uses is its own decision.
24. **No global state.** Clocks, HTTP clients, caches and random sources are
    passed in or owned by an instance, never read from a global the
    application cannot replace in a test.
25. **Logging.** The library reports through the language's standard logging
    or tracing facade, or a hook the application supplies. The unexposed
    cause of rule 8 goes there and nowhere else, and secrets (rule 14) never
    do.
26. **Divergences are ledgered.** A language that must differ from this guide
    or from another language's observable behavior records it in its guide's
    decisions table, with the reason, and in its expected-failures ledger
    where a shared case is affected. An unledgered difference is a bug.
27. **Conformance bar.** A language is supported when CI runs the server,
    client and cross-language suites and the contract kit against it, and
    its `untested` and expected-failures lists have been reviewed.
