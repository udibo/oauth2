# Porting TypeScript to Rust

Every Rust implementer, human or agent, follows this guide so the ports stay
consistent. The goal is the same protocol behavior as `@udibo/oauth2` with an
API a Rust user finds natural. Where the two pull apart, behavior wins over
shape: a Rust function may take different arguments, but for the same request
it must give the same answer, the same error code and the same error
description.

## Workflow for one module

1. Read the TypeScript module and its `*.test.ts` file in full. The tests are
   the specification; JSDoc can be out of date.
2. Find the module's row in [`EXPORTS.md`](EXPORTS.md). If the planned Rust
   path no longer fits, change `porting/export-map.json` in the same pull
   request and run `node scripts/export-map.ts`.
3. Port the tests first, case for case, as `#[cfg(test)]` unit tests or
   doc tests. Keep each TypeScript case's inputs and expected outputs. Add a
   case for every trap below that the module can hit.
4. Port the code, following the patterns and traps below.
5. Get an adversarial review (see _Review_), fix what it finds, and add each
   finding as a test.
6. Where shared vectors exist in `conformance/vectors/`, load them in the
   tests; a vector beats a hand-copied case.

## Naming

Concept names are the same in both languages, cased per language.

| TypeScript | Rust |
| --- | --- |
| `generateCodeVerifier` | `generate_code_verifier` |
| `CODE_VERIFIER_MIN_LENGTH` | `CODE_VERIFIER_MIN_LENGTH` |
| `BasicScope`, `AuthorizationServer` | same |
| `TokenReaderInterface` | `TokenReader` (Rust traits carry no `Interface` suffix) |
| `HonoBffOptions` | `BffOptions` in `udibo-oauth2-axum` (framework prefixes go) |
| `models/scope.ts` | `udibo_oauth2::scope` |
| error constant `InvalidScopeError` | `ErrorCode::InvalidScope` |

`EXPORTS.md` applies these rules to every public export, and
`porting/export-map.json` records the exceptions. CI fails when a TypeScript
export has no row (`node scripts/export-map.ts --check`), so a new TypeScript
export is mapped in the pull request that adds it.

## Patterns

| TypeScript | Rust |
| --- | --- |
| Interface with methods (a service, a store) | Trait. Optional methods get a default body or move to a second trait. |
| Interface with a default implementation (`ScopeInterface`, `BasicScope`) | Trait plus a struct that implements it (`Scope`, `BasicScope`) |
| Class with state | Struct with private fields and methods |
| `new Scope(text)` through a constructor type | `FromStr` (`text.parse::<S>()`), required by the trait |
| `toString()` | `Display` |
| `toJSON()` | `Serialize` |
| `equals(other)` | `PartialEq` |
| `size` getter | `len()` and `is_empty()` |
| `[Symbol.iterator]` | `iter()` or a `tokens()` method returning `impl Iterator` |
| A method taking `Foo \| string` | Takes `&Foo`; the caller parses the string first |
| Method returning `this` for chaining | Returns `()`; chaining is cosmetic |
| Union of string literals | `enum` with `as_str()` and `FromStr` |
| Discriminated union | `enum` with data |
| Options object (`{ a?: number }`) | A builder, or a struct with `Default` for plain data |
| `Promise<T>` | `async fn` returning `T`; sync when the TypeScript is async only because Web Crypto is (hashing, HMAC) |
| `Promise<T \| undefined>` | `Result<Option<T>, E>` when it can fail, `Option<T>` when it cannot |
| A thrown `OAuth2Error` subclass | `Err(OAuth2Error)` with an `ErrorCode` |
| `tryX()` returning `undefined` on failure | `try_x()` returning `Option`, written as `x().ok()` |
| `Date`, `Date.now()` | The injected `Clock` and `SystemTime` |
| Generic `<Client, User, Scope>` on every class | One `OAuth2Types` trait with associated `Client`, `User` and `Scope` types |
| A `Record<string, Fn>` registry (`ChallengeMethods`) | A struct over `HashMap<String, Arc<dyn Trait>>` with `Default` holding the built-ins |
| A regular expression on input | Hand-written byte checks; add a regex crate only for genuinely regular languages |
| Web Crypto (`crypto.subtle`, `getRandomValues`) | `crate::crypto`, the provider; never a backend crate directly |
| A grant's `requiredServices`, checked after each `resolve` | Nothing: the grant's trait bounds on its services do it at compile time |
| `grants` slots that accept a subclass of a built-in grant | Slots take the built-in grant only; a different grant type goes in `extra` |

## Traps

Each of these has broken a port. Check every one the module can reach.

- **`length` is UTF-16 code units**; Rust's `len()` is bytes. They agree only
  for ASCII. When a check runs before a charset check that rejects non-ASCII
  (PKCE's 43 to 128), byte length is safe; otherwise count with
  `encode_utf16().count()` and say why.
- **`number` is a float.** Decide the integer type from the domain (`u64`
  seconds, `usize` lengths), reject negatives, fractions and values above
  2^53 where the TypeScript would, and never `as`-cast input.
- **`undefined`, `null` and missing JSON fields** are three cases. Serde makes
  missing and `null` both `None` unless told otherwise; check what the
  TypeScript does with each.
- **Lone surrogates.** A JavaScript string can hold an unpaired UTF-16
  surrogate; a Rust `&str` cannot. Where the TypeScript throws on one
  (`encodeURIComponent`) or replaces it (`TextEncoder` gives U+FFFD), the Rust
  input type rules the case out; note it in the review rather than emulate it.
- **Falsy strings.** `if (!value)` treats `""` like a missing value.
  `parse_basic_auth(Some(""))` must give "authorization header required", the
  TypeScript's message for both.
- **`trim()` and `\s` are not Rust's whitespace.** JavaScript's set is
  Unicode `White_Space` without U+0085 plus U+FEFF; Rust's `str::trim` and
  `char::is_whitespace` include U+0085 and leave U+FEFF. The identity crate's
  `js_trim` and `is_js_whitespace` match JavaScript.
- **Milliseconds and seconds.** TypeScript `Date` is milliseconds; JWT and
  OAuth fields are seconds. Name Rust fields and parameters with the unit or
  use `Duration` and `SystemTime`.
- **Duplicate form and query parameters.** `URLSearchParams.get` returns the
  first; OAuth requires rejecting some duplicates. Port the TypeScript's exact
  rule per parameter.
- **base64 versus base64url, and padding.** `atob` accepts missing padding,
  rejects `==` on a length not divisible by 4, ignores leftover bits and
  rejects `-` and `_`. Match the decoder the TypeScript calls, not the one
  that seems right.
- **`atob` returns a byte string.** Each byte becomes the character U+0000 to
  U+00FF, so raw UTF-8 reads as Latin-1 (`é` becomes `Ã©`). Basic auth keeps
  this so both languages accept the same headers.
- **`decodeURIComponent` throws** on a bad `%` sequence or invalid UTF-8
  (overlong, surrogate). Find what the TypeScript does with the throw; basic
  auth falls back to the raw segment.
- **JavaScript regex semantics.** Without the `m` flag, `$` matches only at
  the end of input; `.` never matches `\n`, `\r`, U+2028 or U+2029; `\w` is
  ASCII `[A-Za-z0-9_]`; `[\w-.]` is a literal `-`. With the `i` flag and
  without `u`, only ASCII letters fold.
- **Header names are case-insensitive** and the `http` crate lowercases them;
  header values are bytes, not guaranteed UTF-8.
- **Panics on input.** `unwrap`, `expect`, `panic!` and slice indexing are
  denied outside tests. Use `get`, `split_once`, `strip_prefix` and return an
  error. The one allowed panic is the operating system's random number
  generator failing (`crypto::random_bytes`), where Web Crypto throws and no
  caller can continue safely.
- **Side effects in `debug_assert!`** vanish in release builds. Never put a
  call with an effect inside one.
- **Object property lookups on a map.** TypeScript code guards against
  `__proto__` and `toString`; a Rust `HashMap` has no prototype, so the guard
  goes but the test that sends those names stays.
- **Comparison of secrets.** Where the TypeScript uses a constant-time
  compare, use `crypto`'s; where it uses `===` on a non-secret (a PKCE
  challenge), plain `==` matches it.

## Decisions

| Decision | Why |
| --- | --- |
| Crypto backends are additive: with both `aws-lc-rs` and `rust-crypto`, aws-lc-rs is used; with neither, a compile error names the features. | Cargo unifies features across a dependency graph, so a compile error on both breaks any application whose dependencies choose differently, and breaks `--all-features` builds such as docs.rs. |
| `getrandom`'s `wasm_js` feature is on for `wasm32-unknown-unknown` with `rust-crypto`. | Workers and browsers provide `crypto.getRandomValues`; without it the crate cannot build for the wasm target CI checks. |
| PKCE challenge methods are a sync trait. | The TypeScript is async only because Web Crypto's digest is. |
| `ErrorCode` is `#[non_exhaustive]`. | New OAuth error codes must not be a breaking change. |
| JWS is hand-rolled on `crate::crypto`, not `jsonwebtoken`. | The TypeScript hand-rolls JWS on Web Crypto and signs ML-DSA-44, -65 and -87, which `jsonwebtoken` 12 does not support; it also brings its own crypto backends and validation defaults (a 60-second leeway) that the TypeScript does not have. The provider's sign and verify already pass `jws.json`. |
| The provider signs ES256, RS256 and ML-DSA. It verifies those, EdDSA, ES384, ES512, RS384, RS512 and PS256 to PS512; the rest are `verify_only`, and generating or importing a signing key for them is `Unsupported`. RustCrypto verifies ES384 and ES512 with `p384` and `p521`. | The same signing set as the TypeScript. EdDSA appears only in passkey verification. The other algorithms are what the TypeScript `JwksTokenReader` accepts from a third-party issuer. `crypto/testdata/verify-only.json` holds signatures aws-lc-rs made once, so the RustCrypto-only build checks them too. |
| `rust-crypto` verifies RS256 but cannot sign it or import an RSA private key. | The `rsa` crate's private-key operations are open to RUSTSEC-2023-0071 (Marvin), which has no fix; public-key verification is not affected. Servers that sign RS256 use aws-lc-rs. RSA keys are accepted from 2048 to 8192 bits. |
| `fips` turns on aws-lc-rs's FIPS module, and CI builds it on Linux only. | Its build needs Go and Perl; macOS and Windows test rows list every feature but `fips`, and docs.rs builds without it. A `fips` test checks the module is active. |
| `bindgen` and `prettyplease` resolve to the same `syn` major in `Cargo.lock` (both on `syn` 3 today). | `bindgen`, a build dependency of the FIPS module, allows `syn` 2 or 3 and `prettyplease` 0.2 or 0.3, and fails to compile when the lock gives them different `syn` majors. When the Linux `--all-features` jobs fail in `bindgen`, `cargo update -p prettyplease` to the version on `bindgen`'s `syn`. |
| Store traits are declared with `async-trait` (re-exported as `udibo_oauth2::services::async_trait`), return `Result<_, OAuth2Error>`, and are used as `Arc<dyn Trait<T>>`. | Native `async fn` in traits is not object-safe, and the server holds stores as trait objects; `async-trait` is what Rust users implement store traits with (`tower-sessions` does the same). Its boxed `Send` futures cost one allocation per call, small next to a database round trip. A store failure is `OAuth2Error::unexpected`, as a thrown non-OAuth error is a `server_error` in TypeScript. |
| Device store operations (`approve`, `deny`, `update_last_polled`, `revoke`) take `DeviceAuthorizationKey::{DeviceCode, UserCode}`, not a record; `DeviceAuthorizationKey::of(record)` picks the code a record carries. | A record read by user code carries no device code, since stores keep only hashes; a key names the lookup explicitly instead of returning the plaintext device code. Agreed with the TypeScript rework (design review finding A). `AuthorizationCodeService::revoke` takes the code string and `ClientService::get_user` takes the client, as in TypeScript. |
| `DeviceAuthorizationService::approve` keeps the stored scope when `scope` is `None`. | TypeScript tells `undefined` (keep) from `null` (clear); no caller clears it. |
| The contract kit is a fixture trait (`Fixture`, whose `new` builds fresh stores, then `ServicesFixture` and one per store; `TokenPolicyFixture` and `TokenGeneratorFixture` need no stores) plus a `run_*_contract_tests!` macro per suite that expands to one test per case. Cases are public `async fn`s tagged `[contract:<id>]` that need no particular runtime: by default each test drives its case with `futures-executor`, and `run_*_contract_tests!(Fixture, tokio::test)` makes them `async fn`s under the attribute given, for a store that needs a runtime. | Rust has no runtime test registration; the macro gives each case its own name and failure without choosing a runtime for the application. Race cases run `CONCURRENT_CALLERS` futures with `join_all`, as `Promise.all` does; `tests/broken_stores.rs` proves they fail a store that reads, yields, then deletes. |
| The token service is split as in TypeScript: `TokenStore` (storage only) with the capability traits `AuthorizationCodeTokenStore`, `DeviceCodeTokenStore` and `RefreshTokenStore`, plus `TokenPolicy`, `TokenGenerator` and `ResourcePolicy`. `TokenReader` needs only the `resource` feature; the rest need `authorization`. A grant names the capability trait it needs in its bounds, so nothing checks for a method at runtime. | Rust cannot ask a `dyn TokenStore` whether it also implements another trait, so a missing capability must fail at compile time (design review findings B and D). The resource server reads tokens through `TokenReader` without the authorization server's code. |
| `TokenStore::save` takes a `Token` and `save_refresh_token` a `RefreshToken`, in place of TypeScript's overloaded `save`. Generators return `SecretString`. | Rust has no overloads, and `RefreshToken` wraps a `Token` rather than extending it. A token value is a credential, so it stays redacted from `Debug` from the moment it is minted. |
| `AccessTokenRequest` and `RefreshTokenRequest` borrow what they describe and are `#[non_exhaustive]`: build one with `new(client)` (and the user, for a refresh token), then set the public fields. | One request struct replaces seven and nine positional arguments (design review finding C); `non_exhaustive` lets fields be added without breaking callers. |
| `DefaultTokenPolicy` is a struct with builder methods; `with_refresh_token_lifetimes(lifetime, max_lifetime)` sets both refresh lifetimes in one call and refuses a lifetime past the cap. | Two separate setters would make the check depend on call order: setting a cap below the 14-day default first would fail. |
| A contract case that a fixture flag turns off (`revoke_code_checks_client`, `revoke_code_checks_verifier`, `supported_resource`, `claim_barrier`) passes without running, and the case that names what goes unchecked prints it to stderr. | Rust's test harness cannot skip a test at runtime; TypeScript registers the same cases with `it.skip`. |
| A `Resolver<T>` resolves each request's context once, from its head (`http::request::Parts`), never its body. The resource server needs `ResourceContext<T>` (its `token_reader`, and the trusted `origin` DPoP checks against); the authorization server's context extends it. `StaticResolver` hands every request one shared context. | TypeScript's `resolve` callback returns plain objects and grants resolve again on their own; a trait with an associated context type resolves once and lets each server name what it needs in its bounds. Agreed with the authorization server port (#306 to #310). |
| `ResourceServer` returns every 401 and 403 with its `WWW-Authenticate` challenge already set on the `OAuth2Error`, so there is no `handleAuthError`, `createErrorResponse` or `throwOnError`; an adapter renders the error with `error_response`. `assert_scope` and `assert_authorized` take the scope type rather than a string. | The error carries its headers in Rust, so the challenge travels with it; rendering is the adapter's job (#302). |
| Outbound requests go through an `HttpClient` trait (`udibo_oauth2::transport`) in place of an injected `fetch`: it sends an `http::Request<Bytes>` within `HttpLimits` (a deadline covering the whole body, and a response size cap) and returns the whole response, never following a redirect. The `reqwest` feature provides one; `is_public_address` is the check an implementation applies when private networks are refused. | Rust has no global `fetch`, and the deadline, size cap and redirect refusal the TypeScript applies around `fetch` belong to the transport that reads the socket. A trait lets Workers, mTLS and test clients plug in; `http` types are what tower and every Rust HTTP client already speak. |
| `IntrospectionMapper` (`client`, with `user` defaulting to `None`) replaces the `getClient` and `getUser` callbacks. The reader refuses (answers `None` for) an active response whose registered members do not have their RFC 7662 types, or whose scope the scope type refuses. An `exp` too large for a JSON parser to read as a number (such as `1e400`) makes the body unreadable, a `server_error`, where the TypeScript reads `Infinity` and refuses the token. | A trait holds async methods without boxing closures. `serde_json` refuses numbers past `f64`'s range rather than reading infinity; an authorization server that sends one is misconfigured either way. |
| `JwksTokenReader` refreshes a stale key set in the read that finds it stale, while no refresh is running; other reads keep the cached keys. Callers that wait on a running refresh share its result: when it leaves no keys they get `temporarily_unavailable` ("jwks is unavailable"), not the refresh's own error. `JwtAccessTokenMapper` receives `JwtAccessTokenClaims` with `client_id` and `jti` already read from the configured claims. | The crate spawns no tasks (it picks no runtime), so TypeScript's fire-and-forget background refresh becomes an inline one, and a `try_lock` keeps it to one request at a time. The single-flight lock is `futures-util`'s async mutex, which works on any executor. |
| `verify_dpop_proof` takes the request's `HeaderMap` and a `DpopProofTarget` whose `url` is a parsed `Url` and `method` an `http::Method`, and returns `Result<Option<DpopProof>, OAuth2Error>` with `invalid_dpop_proof` or `use_dpop_nonce` (its `DPoP-Nonce` header attached) as the error. Two `DPoP` header lines are refused like one value holding two proofs. `DpopReplayStore::spend` and the `DpopNonceOptions` methods return `Result`, and `DpopNonceOptions<T>::required` takes `Option<&T::Client>`. `DpopProof::jwk` is the public key as a JSON object. A server passes its own clock when `DpopOptions` names none. | Stores in this crate report failures as `OAuth2Error` rather than throwing. `http` types keep the module free of any web framework and buildable for wasm32, so the token endpoint and the resource server share it. |
| `ResourceServer::with_dpop` takes `DpopOptions<T>`; `with_dpop_url` takes a function of the request head and the context's origin returning `Option<Url>`, where TypeScript's `dpopUrl` takes the `Request` and the context. A `None` URL refuses the request with `server_error`, as the TypeScript does. `PresentedToken::scheme` is `TokenScheme::Dpop` for the `DPoP` scheme. | The head is what the resolver sees too, and the origin is the only part of the context the URL needs, so the closure does not depend on the resolver's context type. |
| The client's storage traits (`TokenStorage`, `RefreshTokenStorage`, `AuthRequestStorage`) are async and return `Result<_, OAuth2Error>`. `AuthRequestStorage::take` is a provided method that reads then deletes, where TypeScript's is optional; `AuthRequestStorageFixture::atomic_take` replaces the suite's `take: false`, and `ClearScope` replaces `clear: "all" \| "scoped"`. `AuthRequestRecord::max_age` is `Option<Option<u64>>`: `None` when nothing was recorded, `Some(None)` for a request that carried no `max_age`. Times are `SystemTime`, tokens and the verifier `SecretString`. | A trait cannot have an optional method, so the fallback becomes the default body and the fixture says whether it was overridden. The double option keeps the TypeScript distinction between an absent field and `null`, which the callback depends on. |
| `AuthRequestStorageFixture::open_handle` replaces `openHandle`, and dropping a handle replaces `closeHandle`. The independent-handles race opens every handle first, then runs the takes as concurrent futures on the case's executor rather than on separate threads. | A store whose handles need a runtime, such as a Tokio database pool under `#[tokio::test]`'s single-threaded runtime, would deadlock when driven from other threads; each handle holds its own connection, so the takes still overlap at the backing store. |
| `EventBus::subscribe` returns a `Subscription` whose `unsubscribe` removes the listener; dropping it leaves the listener registered. A listener that panics is caught, as TypeScript catches a throwing one. `ClientEvent::Error` carries an `OAuth2Error`. | A returned closure would need boxing; a handle is the usual Rust shape. Unsubscribe-on-drop would silently remove listeners whose handle the caller ignores. |
| `DpopKey::generate` keeps the private key inside the value with no accessor, and `create_dpop_proof` takes `DpopProofClaims` (a `&Url`, plus `with_access_token`, `with_nonce` and `with_clock`). | The Rust equivalent of Web Crypto's non-extractable key. |
| `DiscoveryCache::resolve` takes the load as a boxed future (`DiscoveryLoad`) and returns a `DiscoveryCacheEntry` whose `metadata` is an `Arc` and whose `expires_at` is `None` for never. `MemoryDiscoveryCache` gives concurrent misses for one issuer one load and its outcome, error included, as TypeScript does (`discovery-cache` contract): the first caller runs its borrowed load under a per-issuer lock and leaves the outcome for the callers waiting on it. If that caller is cancelled, the next waiter runs its own load, and the last caller to leave removes a load that never finished. | An `Arc` shares one immutable document as TypeScript's deep freeze does. Sharing one in-flight future would need it to be `'static` and `Clone`, which a load borrowing the client is not, so the outcome is shared instead of the future. |
| `DirectClient::new` takes `DirectClientOptions` (`new(client_id, http)` plus `with_*` builders) and returns `Result`; a configuration TypeScript refuses with a `TypeError` is a `server_error` (a misconfiguration). There are no browser defaults: without auth-request or refresh-token storage, a sign-in fails as it does outside a browser in TypeScript. | Rust has no `TypeError`; the client's other misconfigurations are already `server_error`. |
| `handle_authorization_callback` and `verify_authorization_response_issuer` take the callback's form-encoded parameters as a `&str` (the redirect URL's query or a `form_post` body). | The `URLSearchParams` equivalent without choosing a URL or web framework type. |
| An error code the server returns that `spec/errors.yaml` does not list becomes `server_error`, its description starting with the code. | `OAuth2Error` holds an `ErrorCode`, which has no variant for an arbitrary code. |
| Discovery follows up to 10 redirects itself, since every `HttpClient` refuses to follow one; every other call refuses a redirect, as in TypeScript. | `fetch`'s `redirect: "follow"` has no `HttpClient` equivalent. |
| Concurrent `refresh` calls wait on one lock and take the result of a refresh that finished while they waited, when the session has not changed since they were called; concurrent callbacks for one `code` share one exchange the same way. | Sharing one in-flight future would need it to be `'static` and `Clone`. |
| `exchange_code(code, authorization_code, token)` and `exchange_device_code(device_code, authorization, token)` take the `IssuedToken` (with its refresh token, when one was issued) and answer `Result<CodeExchange<T>, OAuth2Error>`: `Exchanged(issued)`, `Claimed` or `Refused(error)`, keyed on the presented code. A store failure is the `Err`. | TypeScript's `CodeExchange` union as an enum; a thrown failure becomes the `Err`. A TypeScript `Token` carries its refresh token at run time; Rust's `Token` cannot, so the exchange takes `IssuedToken`. `spec/exchange.yaml`'s `failed_other` row is TypeScript-only, because a Rust store fails only with an `OAuth2Error`. |
| `poll_device_token` takes `PollDeviceTokenOptions::new(sleep)`, where `sleep` is a caller-supplied `Sleep` (a function of a `Duration` returning a future); polling stops when the caller drops the future, where TypeScript takes an `AbortSignal`. | The crate picks no async runtime, so it cannot sleep on its own, and dropping a future is how Rust cancels. |
| `DirectClient::fetch` takes an `http::Request<Bytes>` and the `HttpLimits` to send it within, and returns the `http::Response<Bytes>`. Token type hints (`revoke`, `introspect`) are `Option<&str>`. | The `HttpClient` transport works on buffered `http` types; a hint is free text an authorization server may define. |
| One `ClaimBarrier` replaces TypeScript's `CodeExchangeBarriers`, `DeviceCodeExchangeBarriers` and `TokenRotationBarriers`, and `ClaimFixture::claim_barrier` replaces `exchangeAwaitsBarrier` and `rotateAwaitsBarrier`: a store awaits `after_claim` in all three steps, or returns `None` when none of them awaits between its claim and its insert. With `None`, the held cases print what they skip to stderr and the revocation schedules run as overlapping calls. | The three TypeScript interfaces are identical, and a store that awaits inside one of the three steps awaits inside all of them. `tests/held_stores.rs` runs the suites against a store that locks per key and awaits the barrier, and proves the held cases fail stores that never await it, take no lock, or keep the claim when the insert fails. |
| The persistence-failure cases (`leaves-code-claimable-persists-nothing`, `leaves-authorization-claimable-persists-nothing`, `leaves-parent-live-persists-nothing`) fail the insert through `ClaimBarrier` without holding it, and pass without running when the store has no barrier. | TypeScript passes a token whose getter throws; a Rust token cannot fail to read or serialize, so the barrier is the only point a store's insert can be made to fail, and a store without one has no insert failure to test. |
| The in-memory user store keeps salted SHA-256 password hashes. | PHC credentials move to `udibo-oauth2-identity`; a store that dies with the process needs no work factor. |
| One `OAuth2Error` struct with an `ErrorCode` enum replaces the per-code error classes; `ErrorCode` lists only `spec/errors.yaml`'s codes, and `ErrorResponse::error` stays a string. | A test checks the enum against the spec. A client must still read error codes this crate does not know. |
| `OAuth2Error` exposes its description only below status 500 unless `with_expose` says otherwise, and an empty description counts as none; the fallback text follows the actual status. | That is `@udibo/http-error`'s rule, so a `server_error`'s internal message never reaches a response. The default texts are copied from it until the Rust crate (udibo/http-error#19) lands with problem-details output. |
| Models are structs with public fields, `#[non_exhaustive]`, and a `new` taking the required fields; `ClientInterface` is a `Client` trait whose defaults match omitted fields. | Store implementations build and read every field, and new optional fields stay non-breaking. |
| Secrets in models are `SecretString`: redacted `Debug`, constant-time equality, zeroed on drop, serialized as the plain value. | Response bodies must carry tokens; logs must not. |
| `Authorization::has_scope` answers `false` for a scope that does not parse. | The TypeScript throws `invalid_scope` from a predicate documented never to throw. |
| Introspection `exp`, `iat` and `nbf` are `f64`. | A JSON NumericDate may carry a fraction and the TypeScript accepts any number. The introspection reader must answer `invalid_token`, not a server error, for a body that does not deserialize (`"active": "true"`), as the TypeScript does. |
| `TokenType` reads case-insensitively and writes `Bearer` or `DPoP`. | RFC 6749 section 7.1 makes `token_type` case-insensitive. `expires_in` is `u64`; the client port decides how to read a fractional one, and the token endpoint writes 0 for a token issued already expired, where TypeScript writes a negative number. |
| `SystemClock` reads `Date.now()` on `wasm32-unknown-unknown`. | `SystemTime::now()` panics there. |
| `insufficient_scope`'s `requiredScope` extension moves to the resource server port. | Only its `WWW-Authenticate` challenge reads it. |
| `base64url_decode` is hand-written, not the `base64` crate. | It must accept and refuse exactly what the TypeScript decoder does: up to two trailing `=`, leftover bits ignored, a length of 1 mod 4 refused. |
| Sealing is synchronous and `derive_seal_key` returns a `SealKey` that zeroes on drop and redacts `Debug`. | The TypeScript is async only because Web Crypto is; `seal.json` checks the output is byte-compatible. |
| `safe_return_to` takes `max_length` as `usize` (`usize::MAX` for no limit) and counts UTF-16 code units; `url::Url` resolves the value. | JavaScript's `Infinity` and `String.length`. The WHATWG parser the `url` crate implements is the one `new URL` uses. |
| `login_continuation` starts a fresh login when `authorize_endpoint` does not parse; `unseal_json` parses with `serde_json`'s limits (under 128 levels deep, no lone surrogates, BOM or invalid UTF-8). | The TypeScript throws on a malformed endpoint; untrusted input must not panic, and a fresh login is the safe side. Sealed sessions and state stay far below the depth limit, and a `String` cannot hold a lone surrogate. |
| Host parsing uses the `url` crate, which applies UTS 46 checks (punycode validity, the bidi rule) that Node's URL parser skips. A host such as `xn--.com` or one with an RTL label beside a wildcard is refused in Rust where TypeScript accepts it, in `is_public_suffix` and the redirect URI checks. | A differential run of about 128,000 inputs found no other difference. Rust is the stricter side in every case and follows the WHATWG URL standard, so it fails closed: it never accepts a redirect URI or wildcard TypeScript refuses. |
| The Public Suffix List snapshot is generated into `public_suffix/rules.rs` by the TypeScript `pnpm psl:update`, and a TypeScript test fails when the two snapshots differ. | One fetch refreshes both languages, and the scheduled freshness pull request carries both files. |
| `authenticate_client_credentials` returns `AuthenticatedClient`, whose `ClientAuthMethod` records the check that ran: a verified non-empty secret is `client_secret_basic` or `client_secret_post` by how it arrived, anything else `none`. `extract_client_credentials` keeps the transport on `PresentedCredentials`. | Grants decide replay revocation and DPoP binding from how the client authenticated; reading it from the request again, as TypeScript did, can label an unverified secret as authentication (design review finding F). |
| `OAuth2Types::User` implements a `User` trait: `id()` returns `Cow<str>` and is the `sub` every token, ID token, UserInfo and introspection response states. There is no `subjectOf` option and no subject override in either language; TypeScript's `UserInterface` requires `id: string` and always states it as `sub`. User ids must not equal client ids. | One identifier for revocation and `sub`, so they cannot disagree (PR 395 review finding 2); `revoke_by_user` takes `id()`. |
| `User::username` (default `None`) is the `username` introspection states; TypeScript reads an untyped `username` property. `MemoryUserShape` is now implemented for every `User`, and `MemoryUserService::add` refuses a user without a username. | A typed method replaces a duck-typed property read; the in-memory store needs the same name for the password grant. |
| `CanIntrospect` and `IntrospectionClaims` are traits that receive the context; a closure `Fn(&Client, &Token, TokenTypeHint) -> bool` is a `CanIntrospect`. Introspection writes `exp` as an integer, as TypeScript's `Math.floor` does. | Hooks receive the resolved context (design decision). `IntrospectionResponse::exp` is `f64` for reading, which would serialize as `1700000000.0`. |
| The authorization server's context is a `ServerContext<T>` trait (extending `ResourceContext<T>`) that the resolver returns once per request; grants and hooks take it as an argument. Its token store is an associated type, so a grant can require a capability trait on the same store the server revokes through. `MemoryContext` in `udibo-oauth2-testing` implements it over the in-memory stores. | TypeScript resolves services up to three times per token request, in the server and in each grant (design review finding G). The TypeScript rework mirrors the single resolution under #366. |
| Grants are a `Grant<T, C>` trait registered on a builder; `build()` refuses two grants with one grant type. `issues_id_token` has no default. The token endpoint returns `IssuedToken::Access` or `IssuedToken::WithRefresh` instead of checking for a `refreshToken` field. | No map key can disagree with `grant_type`, and a grant must say whether its tokens stand for a user's sign-in (design review findings E and F). |
| Each grant lists its own single-valued token parameters (`singleton_parameters`), checked before the context resolves; TypeScript keeps one switch over grant type names. A request for an unregistered grant type therefore answers `unsupported_grant_type` even with a repeated parameter another grant would refuse. | A grant added by an application declares its own parameters. Agreed with the TypeScript rework (#366), which moves to the same rule. |
| Endpoints return `Response`, with `try_handle_*` variants returning the prepared `OAuth2Error`; there is no `throwOnError`. Request bodies arrive buffered (`Request` is `http::Request<Bytes>`), and a body over `max_body_bytes` is refused with 413 before the context resolves. | The adapter caps the read with the same limit (#310). |
| Failures the server logs and does not answer (a failing `OnRotatedOutRevocation` hook, a failed revocation of a token refused for its DPoP binding) are `tracing` events. | A library must not write to stderr; `tracing` lets the application route the event. |
| Grants carry no `GrantOptions`/`resolve`: they read the stores from the context, and a grant that issues refresh tokens passes its clock to `generate_token` (`refresh_clock`) instead of a `GrantSettings` object. Scope parsing uses `T::Scope: FromStr`, with no `Scope` constructor option. `generate_token` returns an unsaved `IssuedToken`, and `cap_at_family_expiry` takes one. `binding_extensions` returns empty extensions rather than `undefined`. | The context is resolved once by the server (see `ServerContext`), and `IssuedToken` already names whether a refresh token was issued. |
| Resource indicators are opted into with `with_resource_indicators(policy)` on the grant. The IPv6 literal inside a `resource` URI is checked with the `url` crate's URL Standard host parser, which the TypeScript `new URL` check also runs, except that Rust refuses a tab, LF or CR inside the brackets where the URL parser silently strips them. | Fails closed: TypeScript would bind a resource string holding the control character. Otherwise the accepted set matches TypeScript (checked differentially over 1,322 strings in review). |
| Built-in grants register through typed builder methods (`client_credentials(ClientCredentialsGrant)`, and one per built-in grant as it lands) instead of an options object of slots; `grant()` takes any other grant and `build()` refuses one of `BUILT_IN_GRANT_TYPES` there. | A typed method cannot hold a grant of the wrong type, so TypeScript's slot/grant-type mismatch error has no Rust counterpart; the order and messages follow `spec/metadata.yaml` and TypeScript. |
| `RefreshTokenGrant<T, C>` is generic over the context so its `OnTokenReuse` hook receives it, like the server's hooks; the `refresh_token` builder slot requires the context's token store to be a `RefreshTokenStore`. `with_replay_grace` takes a `Duration`, so TypeScript's negative or non-finite `replayGraceSeconds` error has no counterpart; `with_resource_indicators()` is the boolean option. | Hooks receive the resolved context (design decision); a store without rotation fails to compile instead of failing at request time. |
| `AuthorizationCodeGrant<T, C>` maps `allowRefreshToken`, `challengeMethods`, `requirePKCE`, `requireClientAuthentication`, `resourceIndicators` and `onCodeReuse` to `with_refresh_token`, `with_challenge_methods`, `with_require_pkce`, `with_require_client_authentication`, `with_resource_indicators` and `on_code_reuse`. Its services are the `AuthorizationCodeContext` capability trait (a `ServerContext` that also has `authorization_code_service()`), and the `authorization_code` builder slot also requires an `AuthorizationCodeTokenStore`. `generate_authorization_code` takes a `#[non_exhaustive]` `GenerateAuthorizationCode` built with `new(client, user)`. The exchange acts on `spec/exchange.yaml`: an `Err` below 500 settles as `Refused` and a `Refused` at 500 or above as `Err`. | A context without a code service, or a token store that cannot redeem codes, fails to compile instead of at request time. One request struct replaces TypeScript's options object, as for token requests. |
| `DeviceAuthorizationGrant<T>` maps `allowRefreshToken` and `clock` to `with_refresh_token` and `with_clock`. Its services are the `DeviceAuthorizationContext` capability trait (a `ServerContext` with `device_authorization_service()` and `verification_uri()`, which TypeScript keeps on the resolved context), registered through the `device_code` builder slot, which also requires a `DeviceCodeTokenStore`. The exchange acts on `spec/exchange.yaml`, and a failed exchange or policy error records a poll. A missing `device_code` is `invalid_request`; TypeScript also refuses a non-string one, which a Rust form cannot hold. The device authorization endpoint is `handle_device_authorization_request` with a `try_` variant; its `expires_in` is whole seconds clamped at 0, where TypeScript's floor of the millisecond difference can go negative. | A context without a device service, or a token store that cannot redeem device codes, fails to compile instead of at request time. |
| `PasswordGrant<T>` maps `allowRefreshToken` and `clock` to `with_refresh_token` and `with_clock`; refresh tokens stay on by default. Its services are the `PasswordContext` capability trait (a `ServerContext` that also has `user_service()`), registered through the `password` builder slot. | A context without a user service fails to compile instead of at request time. |
| `TokenExchangeGrant<T>` takes its three decision hooks (`mayAct`, `impersonation`, `allowPublicClient`) as one `TokenExchangePolicy` trait whose defaults match the TypeScript hooks left unset, and `onExchange` as an `OnTokenExchange` trait. `with_max_actor_depth` returns `Result` instead of throwing `RangeError`. The hooks answer `bool`, so "anything but `true`" cannot occur; an actor token whose user has an empty id is refused with `server_error`, as in TypeScript; the removed `subjectOf` option has no Rust form. Registered through the `token_exchange` builder slot over any `ServerContext`. | Hooks are one trait object, like the other grant hooks; the policy cases that TypeScript tests against loose return values are enforced by types. |
| `handle_authorize_request(request, &dyn AuthenticateUser, Option<&dyn HandleConsent>)` takes trait objects in place of `authenticateUser` and `handleConsent` functions. The hooks answer `Authentication::{Authenticated, Respond, Denied}` and `Consent::{Approved, Denied, Respond}` instead of a user, a `Response` or `null`, and both receive the request, the resolved context and the `AuthorizeAuthentication` (which dereferences to the `AuthenticationRequest`). `try_handle_authorize_request` replaces `throwOnError` for failures before the redirect target is verified. `authorize_request_as_get` answers `Option<Request>`, `None` when the request is already in its GET form, and the converted request drops the original's extensions. The server keeps the code grant in its typed slot, so the endpoint needs no `instanceof`. `is_public_suffix` is a builder method. | An `http::Request` cannot be cloned, so a borrowed original stands for an unchanged request. Tagged answers make the `prompt=none` refusals (`login_required`, `consent_required`) depend on the variant rather than on a runtime type check; a hook gets the context as the grant hooks do (design decision). |
| `SigningKey` is an opaque struct with `generate`, `from_jwk`, `to_jwk` and `sign_jwt` methods; JWKs are `serde_json::Map`s, and signing and verifying are synchronous. `SigningKeyProvider::signing_algorithms` defaults to ES256 as the optional TypeScript field does. `JwtTokenGenerator` is a struct with builder methods in place of `jwtTokenGenerator(options)`, and its size budget is `Option<NonZeroUsize>` (`without_max_token_bytes` for `Infinity`), so a zero or negative budget cannot be expressed. One `UserClaims` trait serves the generator and the server's ID tokens and UserInfo, and always receives the client. Key and budget errors are `server_error`s, and their messages name the Rust option (`max_token_bytes`). `subjectOf` and `assertNoSubjectOf` have no public port: `sub` is `User::id`, and an empty id is refused. | Crypto runs through the crate's provider, whose signing calls are synchronous. A nonzero budget type replaces the TypeScript runtime check. The TypeScript generator's client parameter differs from the server's `userClaims` only by the client argument, so one trait covers both. RS256 keys sign only on aws-lc-rs; `rust-crypto` refuses to generate or import them for signing (the crypto row above). |
| The server's OpenID Connect switches are builder methods: `signing_keys(Arc<dyn SigningKeyProvider>)`, `require_oidc()`, `prompt_values_supported` and `acr_values_supported`, all checked by `build`. `handle_oidc_metadata_request` and `handle_jwks_request` have `try_` variants like the other endpoints. `is_oidc_enabled()` replaces the `oidcEnabled` getter. `ChallengeMethods` keeps insertion order, and `names()` lists them for `code_challenge_methods_supported`. | Configuration errors surface from `build` as everywhere else in the builder. Insertion order matches the TypeScript `Object.keys` order of the challenge method map, so both languages advertise the same list. |
| ID tokens and UserInfo take the builder methods `user_claims(impl UserClaims<T>)` and `max_id_token_bytes(NonZeroUsize)` (default 3,900). `AuthorizationServer::id_token` signs the ID token for an issued `Token`. A refresh response that would carry an oversized ID token leaves it out and reports it through `tracing::error!` where TypeScript calls `console.error`. `handle_userinfo_request` has a `try_` variant, needs no signing keys (TypeScript serves UserInfo without them too), checks DPoP proofs against the configured UserInfo URL, and answers `401 invalid_token` for a token with no resource owner. Its token checks use the resource server's default clock skew and body limit, since the Rust server has no options for them. | A nonzero budget type replaces the runtime check. `tracing` is the crate's diagnostics channel, so applications route the message with their subscriber. |
| RP-Initiated Logout takes an `EndSession` trait through the `end_session` builder method; its argument is `EndSessionRequest` (TypeScript's `EndSessionContext`) and its answer `EndSessionResult` (`refused`, a `HeaderMap`, `fallback`). The hook gets no resolved context, as in TypeScript: the endpoint resolves one only to read a hint or look up a client, so a logout naming neither resolves none, and a resolver failure while reading a hint still ends the session. `handle_end_session_request` has a `try_` variant. The server drops any `Location` the hook returns, also on a 204, where TypeScript keeps it. A registered `post_logout_redirect_uri` that is not an absolute URL is a `server_error` when `state` must be added, as TypeScript's `new URL` throws. A signing-key provider error while reading a hint leaves the hint unread and the logout goes ahead, where TypeScript answers the error before its hook runs. | `Context` already names the resolved per-request context in Rust. The server owns `Location`, as the TypeScript docs say, so a 204 never carries one. A key outage should not keep a person signed in, the same reason a failed context resolution does not. |
| PHC password hash parsing and legacy PBKDF2 hashes move to `udibo-oauth2-identity`. | Only sign-in and migration read them; the provider's PBKDF2 already passes `pbkdf2.json`. |
| `udibo_oauth2::crypto` exposes `HashAlgorithm`, `digest`, `hmac`, `pbkdf2`, `fill_random` and `constant_time_eq`, and `udibo-oauth2-identity` does its hashing, MACs and randomness through them. | Identity hashes passwords, MACs TOTP codes and mints secrets; through the shared provider it gets aws-lc-rs and the `fips` module with no second crypto dependency. `pbkdf2` takes a `NonZeroU32` so it cannot fail. |
| `IdentityErrorCode::Unexpected` (`server_error`, 500) is a store or hook failure; `IdentityError::unexpected(source)` makes one and `From<OAuth2Error>` maps to it. Identity store traits return `Result<_, IdentityError>`. | TypeScript stores throw plain errors that reach the framework as a 500; a Rust store needs one error type for both `identifier_taken` and a database failure. A validator's unexpected failure becomes `weak_password`, as TypeScript traps a throwing validator. |
| `PasswordHasherLike::hash` and `verify` are async, and `PasswordIdentityService` runs PBKDF2 on the calling task. `hash_password` with zero iterations answers an empty string and `verify_password` refuses it. | The crate picks no runtime, so it cannot move the work to a blocking pool itself; an async trait lets an application's hasher do so. TypeScript's Web Crypto rejects zero iterations. |
| The `build_*_url` helpers take only the base and token; the default paths are constants (`VERIFY_EMAIL_PATH`, …) and `build_token_url` takes any other path. They return `Result<String, url::ParseError>`. | Rust has no default arguments; `new URL` throws on a relative base. |
| `LockoutStore::lock` takes `failures` and `locked_until` as arguments rather than a record; `AccountLockout::new(store)` takes the required store, `with_max_attempts` takes `NonZeroU32`, and `MemoryLockoutStore::with_ttl(None)` / `with_max_entries(None)` stand for `Infinity`. A zero TTL is ignored. Identity lifetimes and windows (`with_ttl`, `with_window`, `with_lock_duration`, token `ttl`) clamp to about a century when `now + span` would overflow, so `Duration::MAX` stands for TypeScript's `Infinity`. | The type makes a missing store or zero threshold unrepresentable, as TypeScript's constructor checks do at run time; a zero TTL, which TypeScript refuses with a `RangeError`, would forget every attempt as it is counted, and a builder method has nowhere to return the error. |

## Review

Every ported module has one implementer and at least one adversarial reviewer
working in a separate context. Give the reviewer the TypeScript file, its
tests and the Rust file, tell it which differences are intended, and ask it to
find inputs where the two disagree, running both where it can (`node` runs the
TypeScript source directly). Every confirmed difference becomes a fix and a
test, or a row in _Decisions_ with the reason.

## Trial

This guide was tried on scope, PKCE and basic auth
(`udibo_oauth2::{scope, pkce, basic_auth}`) before it merged. The trial added
the falsy-string, lone-surrogate, `atob` and JavaScript regex traps, the
additive-backend and `wasm_js` decisions, and the rule that the random number
generator is the only allowed panic. The implementer's own tests caught the
falsy-string difference; the adversarial review then compared both languages
on about 350,000 generated inputs across the three modules and found no
remaining difference. The modules also pass `scope.json`, `pkce.json` and
`basic-auth.json` from `conformance/vectors/`.
