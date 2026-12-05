# Porting conventions

Every implementation in this repository, and every future one, gives the same
protocol behavior through an API that reads as native to its language. The
shared [`spec/`](spec/) and [`conformance/`](conformance/) suites pin the
behavior. This guide pins the API shape: which decisions are shared, and how
each language expresses them. Each language's own guide
([`rust/PORTING.md`](rust/PORTING.md), [`go/PORTING.md`](go/PORTING.md)) adds
its language-specific patterns and traps and must not contradict this one.
Where existing code predates a rule here, the gap is tracked in
[#490](https://github.com/udibo/oauth2/issues/490) until it is changed.

## Shared, and native

| Shared across languages | Native to each language |
| --- | --- |
| Concept names (`AuthorizationServer`, `TokenStore`, `ResourcePolicy`) | Casing, and how an interface is marked |
| Error codes, statuses, descriptions and the wire output ([`spec/errors.yaml`](spec/errors.yaml)) | How an error travels: exceptions, `Result`, error values |
| Defaults, limits and lifetimes ([`spec/defaults.yaml`](spec/defaults.yaml)) | How options are passed: options object, builder, struct, keyword arguments |
| Store semantics, proven by the contract suites | Async, cancellation, time and resource-lifetime idioms |
| Text and number rules (see _Text and numbers_) | String and integer types |

## Names

1. **An interface takes the plain concept name.** `Client`, `User`,
   `TokenStore`, `PasswordHasher`. No `Interface`, `Like`, `Impl` or `Base`
   suffix, because the name says what the thing is for, not how the type
   system models it.
2. **The exception is a language whose own convention marks interfaces.** C#
   prefixes `I` (`IClient`, `ITokenStore`). PHP follows PSR and Symfony and
   suffixes `Interface` (`ClientInterface`). Do not carry one language's marker
   into another.
3. **A collision with an application's own names is resolved by the
   language's namespace, not by renaming the concept.** Applications often have
   their own `Client` and `User` types; they qualify or alias ours:

   | Language | An application's `Client` implementing ours |
   | --- | --- |
   | TypeScript | `import type * as oauth2 from "@udibo/oauth2/models";` then `class Client implements oauth2.Client` |
   | Rust | `impl udibo_oauth2::models::Client for Client` |
   | Go | `oauth2.Client` is always package-qualified |
   | Python | `class Client(oauth2.Client)` or a `Protocol` it satisfies |
   | C# | `class Client : IClient` |
   | PHP | `final class Client implements ClientInterface` |

4. **A built-in implementation is named for what distinguishes it:**
   `MemoryTokenStore`, `JwksTokenReader`,
   `DefaultTokenPolicy`. Framework adapters live in a module named for the
   framework and drop the framework prefix where the module already says it.

## Application types and generics

5. **An application names its model types once.** Where a library type needs
   the application's client and user types:

   | Language kind | Form |
   | --- | --- |
   | Associated types (Rust, Swift) | One trait: `impl OAuth2Types for App { type Client = MyClient; type User = MyUser; }`, then `AuthorizationServer<App, R>` |
   | Structural generics (TypeScript) | One object type parameter, as Hono's `Env`: `AuthorizationServer<{ client: MyClient; user: MyUser }>` |
   | Nominal generics without associated types (C#, Java, Kotlin) | `T`-prefixed parameters: `AuthorizationServer<TClient, TUser>` |
   | No generics needed (Go, Python, PHP, Ruby) | Interface values; the application downcasts where it needs its own fields |

   Library code inside a generic type refers to the parameter, never to a bare
   concept name, so `Client` stays free for the interface (rule 1).
6. **The checks a type system can do are not repeated at run time, and a
   check the type system cannot reliably do is done at run time.** A grant
   that needs a refresh-token store says so in its type where the language can
   express it; otherwise the server checks once at construction.

## Errors

7. **One error type carries the OAuth error code as data**, with the status,
   description, URI and response headers from `spec/errors.yaml`. Every
   endpoint renders it the same way: Problem Details or the RFC 6749 JSON
   body, through `@udibo/http-error` or that language's port of it. Clean,
   consistent output is the point, so rendering happens in one place.
8. **Code the application writes returns its language's normal errors.** A
   store, hook or callback raises, throws or returns whatever its database or
   service gave it; the library turns any error that is not already an OAuth
   error into `server_error` at the boundary, keeps the original as the
   unexposed cause for logs, and renders it as rule 7 says. Application code
   that wants a specific answer (`temporarily_unavailable`, `invalid_grant`)
   returns the OAuth error itself, and it passes through unchanged.

   | Language | Application code writes | The library |
   | --- | --- | --- |
   | TypeScript | `throw error` (anything) | `toOAuth2Error` at the boundary |
   | Rust | `?` on any `std::error::Error` (the store error type converts from it) | maps to `OAuth2Error::unexpected`, keeping the source |
   | Go | `return err` | `errors.As` for `*oauth2.Error`, else server error wrapping the cause |
   | Python, PHP, Java, C#, Ruby | raise or throw | catch at the handler and wrap |

9. **A per-code convenience is optional and native.** TypeScript's
   `InvalidGrantError` constructors and exception subclasses in Python, Java,
   C# and Ruby are fine; matching on the code is always possible too.

## Values

10. **A scope is a concrete, immutable value** (a set of scope tokens with
    parse, format, contains and comparison), not a type parameter. Operations
    return a new scope. Applications needing scope policy implement it in
    `TokenPolicy` and `ResourcePolicy`, which already decide what is granted.
11. **A closed set of protocol values is an enum with an open case** where the
    language has enums: grant types, response types, token type hints, error
    codes. The open case (`Other(String)`, a string-backed type) keeps
    extension values readable. Redirect URIs stay strings, because the spec
    matches them as exact strings.
12. **Where "absent" and "null" mean different things, the spec says so and
    each language uses a named three-state form**, never a nested optional:
    an enum in Rust, a small struct or sentinel in Go and Python, a wrapper in
    C# and Java. TypeScript's `undefined` versus `null` is native and stays.
13. **Durations and instants use the language's time types**, and every
    component that reads the time takes an injected clock. Field names say the
    unit where the type does not.
14. **Secrets are wrapped** so that logging or debug-printing a token,
    verifier or key shows a placeholder.

## Text and numbers

15. **The spec, not JavaScript, defines text and number rules.** Each rule
    names its unit and set: length in code points, UTF-16 units or bytes; the
    whitespace set a trim removes; integer ranges; base64 and percent-decoding
    leniency; case folding. Every implementation, TypeScript included,
    implements the named rule rather than emulating another language's
    standard library. A rule that only reproduces a JavaScript quirk is
    reviewed for whether the quirk is wanted before it spreads to a new port.

## Configuration, HTTP and lifetimes

16. **Options use the native form:** an options object in TypeScript, a
    builder in Rust and Java, a struct with zero-value defaults or functional
    options in Go, keyword arguments in Python, an options class in C#. A
    server that serves one tenant can be given its services directly; a
    per-request resolver is the option for multi-tenant servers.
17. **The core takes the language's standard HTTP types and no web
    framework:** `Request`/`Response` in TypeScript, `http` in Rust,
    `net/http` in Go, PSR-7 and PSR-15 in PHP, ASGI-neutral request data in
    Python, ASP.NET Core abstractions in C#. Each framework gets an adapter.
18. **Async and cancellation are native:** promises and `AbortSignal`,
    futures dropped to cancel, `context.Context` first, `CancellationToken`.
    The core never starts a background task or picks a runtime where the
    language has more than one.
19. **Handles end the native way.** A subscription or lease is released by
    `unsubscribe()` in TypeScript, by drop in Rust (with `#[must_use]` and an
    explicit `detach()` to keep it), by a context manager in Python,
    `IDisposable` in C#, and `Close()` or `Stop()` in Go.

## Tests

20. **The contract kit runs in the language's own test framework**, one test
    per shared case, tagged with its contract id, with a fixture or factory
    that builds fresh stores. The coverage check compares the tags with
    `conformance/contracts/` and that language's `untested` list.
