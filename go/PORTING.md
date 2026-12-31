# Porting OAuth2 to Go

The module path is `github.com/udibo/oauth2/go`. It supports Go 1.26 and later.
The module contains the direct client, resource verification and authorization server handlers.

| Go decision | Reason |
| --- | --- |
| An OAuth error wraps an HTTP problem and implements `error`, `Unwrap` and `StatusCode`. | Handlers can select either wire format. A wrapped operational failure keeps its cause for logs while the client sees the default server error. The serializer owns the content type and preserves repeated response fields. |
| `Clock` is a function returning `time.Time`. | Applications supply `time.Now` or a manual clock. Stored times compare in milliseconds. JWTs compare whole current seconds with the unrounded numeric claim. |
| One memory store owns the token, authorization-code and device indexes. | A lock commits each claim and insert together. The store hashes credentials, drops raw values and resolves the current host models on lookup. A grant depends on its required store interface. A refresh credential is an optional typed part of a token so a single Save can commit both credentials. |
| Client and User each expose one identifier method. | Application models pass through grant and policy hooks as interface values. GrantSubject.Subject uses the user ID whenever there is a resource owner and rejects an empty or colliding ID. |
| A context is the first argument of each store or loader operation. | Each discovery waiter can stop independently. The last cancellation abandons its load. Later calls can start anew while the old load unwinds. Each caller receives its own metadata bytes. |
| The memory replay store requires an injected clock and uses one mutex for checking and recording a spend. | Two simultaneous checks for the same proof yield one winner. |
| PKCE uses `crypto/rand`, `crypto/sha256` and raw URL-safe base64. | These implement S256 directly. The Basic credential encoder applies OAuth form escaping separately to each part before Base64. |
| Reusable contract suites accept a fresh-store factory and a test clock. | Adapter authors can run the same named subtests. CI checks executed, passing contract IDs from `go test -json` against the shared catalog and `conformance/untested/go.yaml`. |
| The module depends on the published `github.com/udibo/http-error/go` v0.1.0. | A clean consumer can resolve the exact implementation via Go modules. A local workspace override is optional. |

The `oauthcrypto` package uses Go’s standard library for HKDF, AES-GCM, PBKDF2 and SHA-256. `cipher.NewGCMWithRandomNonce` generates the 12-byte nonce and places it at the start of each sealed value, matching the shared wire format. JWK thumbprints use only the public members required for the key type.


The memory token store reserves the presented credential by grant type and
digest before snapshotting the candidate's application models. A competing
authorization-code exchange waits for the transaction. After commit, the
grant can revoke the issued tokens on a bound replay. After rollback, the
waiting exchange can redeem the code.
The wait respects context cancellation. Device-code and refresh-token
contenders can lose the claim while the winner is preparing its token. A
reservation changes no persistent indexes. The store rechecks the source
record and candidate under its commit lock and releases the reservation on
every exit. A failed insertion therefore permits a retry.
`contracttest.HeldClaims` lets adapters exercise the split between claim and
insert, including rollback and an overlapping refresh through the grant.

`CombinedTokenReader` routes a recognized access-token media type to the
configured JWT reader. Its refusal or error is final. Other token formats go
to introspection. Configure the same custom access-token media types through
`JWKSOptions.Types` when using the local JWKS verifier.

### Resource authorization

`RequireConditions` installs checks after bearer or DPoP authentication.
The handler evaluates delegated scope first, followed by organization,
issuer-wide roles, organization roles and permissions. Scope denial uses the
RFC 6750 challenge. A failed role or permission returns
`insufficient_permissions` without a bearer challenge. `RequestAuthorization`
exposes the same verified claims to handlers. A custom scope predicate can
expand an existing grant only when the token contains at least one scope.

## Verification

Run these commands from `go/` with shell pipeline failure propagation enabled.

```sh
set -o pipefail
go vet ./...
go test -race -json ./... | go run ./internal/contractcoverage
go mod verify
```

For a mutually exclusive store profile, the kit emits a named skip. The
coverage check requires each positive counterpart declared in the Go ledger
to pass in the same fixture. It counts these profiles separately from
passing tests and missing coverage. An undeclared skip fails CI.

The parity inventory uses the shared scenario ledger in `conformance/expected-failures/go.json`, the Go contract ledger and the [vector inventory](VECTORS.md). The [Go tracker](https://github.com/udibo/oauth2/issues/419) records the work for each gap.

## Secrets

`oauth2.Secret` holds every token, code, verifier, client secret, session id,
TOTP secret, recovery code and private key in the models; lookup arguments a
caller presents stay `string`. `NewSecret` refuses `SecretPlaceholder`;
`MustSecret` is for constants and tests, never for request, store or remote
input. `Expose` reads the value, and `Equal` and `EqualString` compare in
constant time and are false when either side is empty, since Go's zero value
merges an absent secret with an empty one.

fmt (every verb), log/slog and encoding/json print `[REDACTED]`. The value
sits behind a pointer because fmt cannot call `Format` on a value reached
through an unexported struct field and prints such fields by reflection; a
pointer prints as an address. Dumpers that follow pointers (go-spew, testify
failure output) still show it. `driver.Valuer`, `encoding.TextMarshaler`,
`encoding.BinaryMarshaler` and gob fail with `ErrSecretEncode`, so a driver
or encoder never stores the placeholder; `sql.Scanner`, `UnmarshalJSON` and
`UnmarshalText` wrap and refuse the placeholder. `internal/secretflow` fails
CI when shipped code converts a `Secret` to an interface outside fmt, log,
slog and errors, which is how a wire body in a `map[string]any` would carry
the placeholder. A `Secret` cannot be compared with `==` or used as a map key.

Records a store writes as JSON have stored forms holding plain strings:
`AuthRequestRecord.Stored` and `StoredAuthRequestRecord.Restore`,
`ClientToken.Stored` and `StoredClientToken.Restore`, `bff.Session.Stored`
and `bff.StoredSession.Restore`, and `external.Transient.Stored` and
`external.StoredTransient.Restore`. The built-in stores use them. `Restore`
fails on the placeholder, so a record written without `Stored` fails when
read.

The token, introspection, revocation and resource endpoints, client
authentication, the token readers, token exchange and identity token flows
refuse the placeholder before any store lookup. `ByDeviceCode` and
`ByUserCode` return the zero key for it. A generator or code issuer that
returns the placeholder fails as a server error.

Divergences: `Equal` and `EqualString` are false for empty secrets, where
TypeScript's `equals` and Rust's `Eq` compare them (an absent secret is
`undefined` or `None` there); token and code generators return `string` (TypeScript's
`SecretInput` union has no Go form) and the library wraps the result;
provider `ClientSecret` options and Apple's `PrivateKey` take a `Secret`
rather than either form; Go cannot zero a string, so exposed values stay in
memory until collected, as in TypeScript.

## Direct client and protected resources

`DirectClient.OpenSession` shares one credential bundle per user session,
issuer, client ID, token endpoint and DPoP key. `ReadToken` reloads it.
The memory store coordinates goroutines. The SQLite adapter encrypts the
bundle and fences stale writers across database connections and restarts.
The adapter takes an application-owned database, a namespace, a clock and
a secret of at least 32 bytes. Its default lease lasts one minute.
Before a stored session presents a refresh token it durably removes that
refresh token. A lost response can require signing in again while any
still-valid access token remains usable. A later caller cannot replay the
old refresh token and revoke the family. Subscribers receive access-token
snapshots after the complete replacement commits.

`DirectClient` performs discovery, confidential client-credentials exchanges
and introspection over an injected HTTP transport. Endpoints require HTTPS.
An explicit option permits plain HTTP to literal loopback IPs for development.
Credential requests refuse redirects. JSON responses have size limits and
duplicate top-level members are errors.

`IntrospectionTokenReader` resolves the client and optional resource owner
through application callbacks. Its optional issuer and audience constrain the
introspection result. `BearerHandler` authenticates an Authorization header
and places the verified token in the downstream request context. It rejects
sender-bound tokens and checks each required scope before invoking the handler.
The resource server also reads bearer credentials from bounded form-encoded
POST bodies. A query-string access token is refused.

The interoperability tests run the shared resource bearer scenarios with Go
serving the protected resource and TypeScript issuing and introspecting its
tokens. They also use a fresh machine token at both implementations. Install
the locked dependencies in `typescript/` and `conformance/runner/`, then run
`go test -count=1 -race -tags=interop ./interop` from this directory.

Use `DirectClient.CallbackStoredResult` to recover the original token
response and the initiating request’s return path, max_age and session
replacement controls. Explicit false is preserved. An explicit max_age
requires OpenID scope, a signed ID token and a valid auth_time on callback.
`RefreshResult` keeps an unrotated credential in the token bundle while
preserving its omission in the raw response.

For the authorization-code grant, keep the `AuthorizationRequest` returned by
`DirectClient.Authorize` with the initiating user's session. Its callback
checks redirect URI, state, issuer and the ten-minute lifetime, then atomically
consumes the PKCE verifier. Copies share that single-use state. This request
handle lives in one Go process. The caller owns token persistence and refresh
serialization. `Refresh` returns the rotated token or retains the old one when
the issuer omits its replacement. `DoBearer` requires a trusted resource origin
chosen by the application. It checks the request against that origin before
attaching the credential. A successful callback supplies OAuth credentials.
Applications can verify the ID token from a code exchange with `DirectClient.VerifyIDToken`.

The JWKS reader uses go-jose v4 for asymmetric signature verification and
accepts ES256 and RS256 by default. It requires the RFC 9068 access-token
profile, the issuer and the resource audience. A valid signature is checked
before any model lookup. The reader caches keys as TypeScript's
`JwksTokenReader` does by default, using the injected clock. It holds the key
set for 10 minutes. The request that finds it older waits for the refresh while
the others use the keys held. A token no held key matches refetches the set, at
most once per 30 seconds. While refreshes fail, the keys held keep verifying
until 24 hours after they were last fetched. With no keys held, a failed fetch
is `temporarily_unavailable` and is retried after up to 1 second, then 2, 4, 8
and 16, then every 30. A fetch runs to completion within the HTTP client's
timeout even when the request that started it is cancelled, as in Python.
Three details differ from TypeScript. When the discovered key endpoint answers
a fetch without a key set, the same fetch runs discovery again and tries the
endpoint it names; the known one stays first until another serves keys. A key set with no
keys is an operational error on its first read too. A token whose key was
replaced under the same `kid` verifies in the request that fetched the
replacement. The cache ages are fixed rather than options. RS256 signing accepts crypto.Signer for hardware-backed
keys and uses the reference member ordering for deterministic shared vectors.

`DPoPVerifier.VerifyProof` returns the verified public key and thumbprint.
Issuer and resource handlers snapshot the configured proof age and future
clock skew. A nonce policy can select authenticated token-endpoint clients.
Resource requests pass no client and return HTTP 401 with the new nonce.
The replay record remains live for the entire configured acceptance window.

A client can set default authorization parameters and override them for an
individual login. Protocol-owned parameter names are reserved in all ASCII
cases. `LoginOptions.Origin` is a trusted deployment origin. Go keeps the
explicit redirect URI intact, and records the alternate issuer with the
pending request for callback validation even on a different instance.

DPoP uses a P-256 signing key supplied by the application. Proofs bind the
method, public URL and, for resource requests, the access token. The resource
handler builds the expected URL from its configured public origin and checks
the embedded key against the token confirmation before spending the proof.
The token client retries a nonce challenge once with a fresh proof.
Proactive nonce caching remains open in #424.

At the token endpoint, every grant and refresh verifies the issuer (when
configured), audience membership and required expiry of any returned ID token
before releasing credentials. A rejected response cannot replace a BFF
session's tokens or reach a custom user resolver. `VerifyIDToken` adds the
signature and identity checks used for the BFF's default user profile.

For Sign in with Apple, use `external.NewAppleProvider` with the Services ID,
team ID, key ID and PKCS#8 key, or inject an assertion factory. The flow
sends a nonce and requests a form POST for scoped logins. Feed the parsed
callback form to `Flow.Finish`. The connector verifies RS256 signatures
against Apple's fixed JWKS and refreshes once for an unknown key ID. It
accepts Apple's boolean and string forms of the verified email claim. The
callback handler can capture the first-login name from Apple's form.

`CheckPermissions` asks a trusted HTTPS endpoint for a fresh decision. Pass
one or more permission names in a slice. The Go result contains booleans for
the requested permissions. A missing or non-boolean decision, a mismatched
resource, or a malformed response fails the check before it returns any grants.


The identity service accepts a default rate limiter and per-flow overrides.
Its optional `LogOnly` mode reports observed limits and account locks
through `IdentityEvent.Enforced`. Credential verification and protection
store errors still determine whether the service can authenticate a user.

The test authenticator accepts per-ceremony registration and assertion options,
including an offered algorithm, a same-RP origin, UV and backup flags, and
a reported counter. Its stored key always has the matching COSE algorithm.
Verifier tests that need malformed registration data supply a
`passkey.RegistrationResponse` directly. The fixture never uses real user keys.

For a standalone signed claims object, use `SigningKeys.SignJWT` and
`VerifyJWT` with a trusted public JWK and an injected clock. The signing key
determines the protected algorithm and key ID. The caller can set the token
type. Generic verification checks signature and expiry and can require a
specific type. Use the ID and access token readers for issuer, audience,
nonce and application policy. Expired logout hints have a dedicated path
inside the issuer's end-session handler.

Grant observers receive a request context and a typed event. Code reuse
reports the digest only after a bound revocation. Refresh replay and
revocation endpoint events are distinct. A retry inside an explicitly
configured grace period still fails. A live family survives only when the
store confirms both the grace window and a live successor. An observer
panic leaves the protocol outcome intact.

Use `oauthtest.NewPasskeyAuthenticator` for WebAuthn application tests.
The fixture chooses a relying-party-offered algorithm, retains private keys
and produces registration and assertion responses for the Go service. Its
public credentials list contains only IDs, handles, counters and algorithms.
The configured HTTPS origin bounds the relying parties it can exercise.
Go 1.27 adds the three ML-DSA algorithms alongside ES256 and Ed25519.

For an in-process issuer, use `oauthtest.NewServer`. Seed users and client
registrations at construction or through its concurrency-safe directory.
Pass the fixture's HTTP client to a real `DirectClient` and hand browser
authorization URLs to `Server.Authorize`. The default approved user is the
first seed. The fixture uses the Go server's endpoint paths and an explicit
clock. Its transport delivers requests only to the fixture origin.

A `DirectClient` can serve many users. Call `NewSession` for one user's
in-memory credentials, pending login and subscriptions. `Subscribe` returns
an idempotent stop function. Events follow commit order. Listeners may read
session state, unsubscribe or reenter the session. The event's access-token
bundle excludes the refresh credential. A failed callback preserves the
current login, and an issuer's `invalid_grant` during refresh clears it.
The BFF commits browser credentials in its own session store.

With `DisallowPrivateNetwork`, the built-in transport checks the resolved
peer during dialing and connects directly. Applications using a custom
transport own its network policy. `DoResourceWithRefresh` makes one retry
for a replayable request after a matching invalid-token challenge and returns
the updated credential to the session owner. `DoResourceWithRefreshFunc` does
the same with a refresh the caller runs, as the BFF does to check a refreshed
ID token against its session before retrying.

Direct client operations return a marked `*Error` for failures reported by the
issuer and failures detected while performing the exchange. This includes
callback validation, transport timeouts and ID token verification. Callers
can use `Error.IsUpstream` to inspect the mark and `errors.Is` to inspect an
underlying diagnostic. A canceled request returns its context error. Endpoint conversion and response writing redact those
errors to `server_error`. Wrapped service errors retain the cause privately.
Exchange stores must return a local refusal directly. A wrapped error or an
upstream failure is operational under `spec/exchange.yaml`. A precommit
failure leaves the presented code claimable.
The BFF callback maps access denial and token refusal to fixed public codes.

## Authorization server

An issuer can install `UserClaims` for signed access and ID tokens and
UserInfo, and `IntrospectionClaims` for authorized inspection of active
credentials. The hooks see the credential's recorded authentication evidence.
The issuer retains ownership of token identity, nonce and sender binding.

Go issuers can use `HandleEndSession` to end the browser session or return a
refusal. The callback receives the registered client when known, the subject
of a verified ID token, and the raw logout hint for chooser UIs. An expired
ID token may identify a previous session. Hosts compare that subject with
their current session. The server owns redirect selection and suppresses
session-clearing headers on refusal. The narrower `EndSession` hook still
requires a current ID token and a registered relying party.

`AuthorizationServer` implements `http.Handler`. Its built-in slots accept
authorization code, device code, refresh token, client credentials, password and token exchange. The constructor
resolves each grant's dependencies once and requires its atomic store slice.
Token exchange requires an explicit `MayAct` decision. Public clients and
impersonation each require an additional policy opt-in. A retained verification
key can validate signed subject tokens during rotation. Only the exact verified
issuer named by `TokenExchangeGrant.AllowMissingSubjectExpiryForIssuer` may
omit `exp`. A present expiry is always checked. Delegated credentials
retain the subject authentication event and both input expiry ceilings.

The authorization callback reports active authentication with
`AuthorizationApproval.Reauthenticated`. An existing session alone cannot
satisfy `prompt=login` or `max_age=0`. A requested maximum age also requires
a recorded authentication time. Go compares whole seconds and accepts the
reference's 60-second future clock skew. Callback changes to the prompt or
maximum age do not alter the controls enforced at issuance.

Applications can also split authentication and consent between
`AuthorizationCodeGrant.Authenticate` and `Consent`. An interaction returned
as an `http.Handler` can render a page or redirect the browser. A silent
request instead gets the corresponding OAuth error without running the
handler. Consent can narrow the policy-approved scope. Without a consent
callback the host must identify the already authorized scope, and a forced
consent request receives `consent_required`.

User grants can disable refresh issuance individually. Code and client
credentials grants can choose a resource policy per grant, and refresh can
explicitly enable or disable preserving an existing resource binding.
`GenerateAuthorizationCode` accepts an approved user grant from a trusted
application and applies the registered redirect, PKCE, scope and resource
checks before storing it.

Extra grants have their own registration list. `ExtraGrantResponses` lets a
grant declare an issued token type, opt into user ID tokens, and validate
its service dependencies before accepting requests. Client credentials never
represents a user sign-in, even when the client has an owner. Client authentication reports
the check performed. A public client may omit its secret or send an empty
secret and resolves with method `none`. A nonempty secret for a public client
is refused before the secret verifier runs. Introspection and revocation default to credentials
belonging to the calling client. Use `CanIntrospect` to authorize a separate
resource server. TypeScript defaults to any client admitted to introspection.

S256 is the default PKCE transform. A host can register additional transforms
in `AuthorizationCodeGrant.ExtraChallengeMethods`. The issuer snapshots the
map, includes the configured names in discovery and pins the method with the
stored code. Plain requires explicit configuration. A host cannot override S256.

The authorization endpoint accepts GET and form POST. A client can omit the redirect URI when it has exactly one registered literal URI. The code store retains the resolved URI and whether the client supplied it. Exchange requires the same presence and, when supplied, the exact value. The application's
`Approve` hook handles login and consent and returns a user, approved scope
and authentication context. Hosts can validate wildcard registrations with `CheckRedirectURIPattern`.
It returns a typed rule violation and uses the same public suffix checks as
the authorization endpoint. Go matches exact redirects first and accepts an ephemeral port for a
literal loopback registration. HTTP loopback transport requires explicit
configuration. Set `IsPublicSuffix: oauth2.IsPublicSuffix` to enable single-label
HTTPS wildcard registrations. The wildcard label uses ASCII DNS characters.
Internationalized parent domains are converted to punycode before the suffix check. Userinfo and fragments are refused. A public client must present the
original verifier to revoke a code's issued family through replay. Refresh
always rotates and uses zero replay grace. When two requests read the same
live parent, the loser of the atomic rotation receives `invalid_grant` and
the winner retains its credentials. A later authenticated presentation of
the spent parent revokes its family. Go requires the original key on
every DPoP-bound refresh, including confidential clients.

A server can set `ServerServices.ResourcePolicy` to authorize a single
RFC 8707 resource for code and client credentials grants. The exact URI is
the access token audience. Code exchange and refresh can omit it or repeat
the original URI. The issuer reads back bound credentials before returning
them to confirm the store retained the audience in each index.

The password grant is opt-in, requires an authenticated client and delegates
credential verification to the application's identity service. Token exchange
also requires an authenticated client and a host `MayAct` decision. It issues
an access token with at most four actors, bounded by the subject and actor
scopes and lifetimes. The store retains the SHA-256 parent link so revoking
the subject disables its delegated descendants. After authorization by `MayAct`,
the optional `Impersonate` callback can preserve the subject's existing actor
chain without adding the exchanging actor.

The device grant returns the host's verification URI and an eight-symbol user
code. The host authenticates the user, rate-limits human code entry and records
approval or denial using the tagged user-code key. An adapter reserves the
device poll atomically before signing or exchanging. Early polls increase the
interval by five seconds. A failed token write still counts as a poll.
`contracttest.DeviceAuthorizations` exercises the adapter's two indexes,
terminal decisions and concurrent claims.

`GenerateSigningKey` supports ES256, RS256 and, on Go 1.27 or later,
the RFC 9964 ML-DSA parameter sets. `SigningAlgorithms` lists the available
algorithms. `ImportSigningKey` validates the private JWK, checks the public
half against a signature and derives a thumbprint when a key ID is absent.
Pin ML-DSA in `JWKSOptions.Algorithms` or `DirectClientOptions.IDTokenAlgorithms`
to verify those tokens on a capable toolchain. ID tokens carrying `at_hash`
require a supported OIDC hash binding.

`NewSigningKeys` accepts an ordered snapshot of private JWKs, with one current key per algorithm. `NewRotatingSigningKeys` also
accepts retired keys in public or private form. It keeps only their public
components so outstanding tokens can be verified during rotation. The issuer
advertises only current algorithms and publishes current keys first in JWKS. Access tokens default to opaque.
A client can opt into RFC 9068 JWTs. OpenID requests use the same issuer keys
for ID tokens. UserInfo requires a user token with the openid scope and gets
additional claims from the host's scoped callback. Logout requires a current
issuer-signed ID token and passes its subject to the host to end the matching
browser session. Logout redirects must exactly match the client's registration.

`TokenBudgets` limits compact signed access and ID tokens. The defaults are
7,900 and 3,900 bytes, respectively. `CheckClientTokenSizes` signs representative
claims with the actual configured key. Built-in grants prepare the ID token
before committing credentials. A budget failure leaves the authorization code
claimable. Extra grants can use `GrantRequest.PrepareResponse` at the same point.

Run `go run ./cmd/conformance-server --exit-with-stdin` to start the seedable
Go issuer. Add `--client` for the direct client harness or `--bff` for the browser BFF harness. All three accept
`--port` and expose a manual clock. CI runs the full shared server catalog
against Go and exercises the four cross scenarios with a Go client and Go
issuer and in both directions with TypeScript. The BFF runner exercises real browser-facing routes against its fake issuer and upstream. CI archives the shared runner
JSON reports for each supported toolchain. The scenario check reconciles the passing IDs with the Go ledger.

## Identity credentials

Account hosts receive server-side `identity.IdentityEvent` values through
`ServiceOptions.OnEvent`. Sign-in refusal reasons, throttled flows, delivery
cleanup and post-reset revocation outcomes are visible to the host. Public
responses preserve the flow's privacy behavior. The event excludes secrets
and raw provider error messages. Code uses distinct account, MFA and passkey
event types. Observer panics leave committed operations intact.

The `identity` package reads the TypeScript password credential shape,
including the legacy PBKDF2 iteration count. The hasher accepts a configurable
upper work factor for imported credentials and reports when a verified password
needs rehashing. PHC parsing rejects malformed or duplicated parameters.

Use `identity.NewMFAService` for authenticator provisioning, confirmation,
verification, recovery-code rotation and disabling MFA. The host supplies an
`identity.EnrollmentStore`. Confirmation promotes the pending secret and saves
recovery hashes in one transaction. Disabling removes both factors together.
Redemption and rotation compare the active secret inside the write, including
when two requests use different service instances. The memory adapter implements
these operations as well as the shared low-level store contract. There is no
boolean convenience wrapper: one built a new service, and so a new attempt
limiter, for every call, which left TOTP guessing unlimited.
Only `MFAService.ConfirmEnrollment` returns the plaintext recovery set.
A configured limiter covers both confirmation and verification. A successful
verification remains spent if resetting the limiter fails.

Passkey authentication accepts an optional attempt limiter and event hook.
Bound ceremonies use a user-specific bucket. For discoverable sign-in, pass a
trusted anonymous key to `FinishAuthenticationWithKey` or configure the HTTP
handler's `AnonymousRateKey`. Finishing spends the challenge even when the
limiter refuses the attempt. `List`, `Rename` and `Remove` take the account
ID explicitly and emit events only for successful mutations.

TOTP accepts 6–8 digits, whole-second periods, and SHA-1, SHA-256 or SHA-512.
The service reads its injected clock. Set Window to 1 for the reference skew
allowance, or leave it at zero to accept only the current step. The maximum
window is ten steps on either side. Activation compares the pending secret
atomically. Verification advances the step only if the active secret still
matches, including across concurrent reenrollment. Recovery code redemption
consumes the stored hash atomically. Applications own authenticated routes and
rate limits for these second-factor operations.

## Passkeys

The `identity/passkey` package uses go-webauthn to parse authenticator
data, validate COSE keys and verify signed assertions. The service checks
the injected clock, consumes a ceremony once, and binds it to the configured
RP, host browser session, ceremony kind and expected user. It offers Ed25519,
P-256 and RSA-SHA-256 credentials. The shared authenticator-data vector's
strict Rust expectations describe Go's handling of the malformed Firefox
117 key. On Go 1.27 or later, `passkey.Options.Algorithms` can also opt in to
ML-DSA-44, ML-DSA-65 and ML-DSA-87 through go-webauthn and crypto/mldsa.
Go 1.26 refuses these configurations at startup. Changing registration
preferences preserves sign-in with existing credentials on a capable runtime.
Use `errors.Is` to distinguish a duplicate registration, unknown credential,
counter regression or lost atomic update. Successful results include a copy
of the credential for the host. The HTTP handler omits this copy from JSON.

Registration asks for discoverable credentials with attestation set to none.
It validates the attestation object's structure and ignores the statement.
A signed assertion can change backup state while preserving backup eligibility.
The optional HTTP handler requires an allowed browser Origin. The application
authorizes enrollment, resolves the browser session and starts or rotates
its authenticated session only after successful verification.

During passkey assertion verification, Go inspects the raw `userHandle`
member before the WebAuthn decoder collapses null and omission. A missing
or empty handle uses the credential's registered owner. An explicit null is
refused, and a supplied handle must be the exact unpadded base64url encoding
of that owner's ID.

Use `RequestLogger(logger, clock, next)` around OAuth routes to log the method,
redacted target, status and elapsed time through `log/slog`. Nested calls that
carry the request context are grouped with the outer call. The writer wrapper
uses httpsnoop to retain streaming, hijacking and HTTP/2 interfaces. Credentials
in query values, headers and bodies are excluded. Paths and query names are
visible. `RedactedRequestTarget` provides the same target for application logs.

`identity.HandlerOptions.Paths` names individual password routes. The handler
checks its configured origin and allowed origins at each mapped route.

## Backend for frontend

A first-party application can supply `Options.SharedSessions` and its existing
cookie name. Its login handler authenticates the user and rotates the session
ID. The BFF attaches the verified credentials atomically to that user's live
record. An unchanged cookie keeps the application's original attributes.
`MemorySessionStore.Attach` preserves the original deadline and serializes
with refresh. A revoked session or mismatched subject fails the callback.

Use net/http host routes with a configured BFF handler per trusted deployment
origin. LoginOptions can select scope, extra parameters and authentication age
from the request. The browser callback and the CSRF check use the handler's
configured origin. The Go encrypted-cookie profile spends a rotated cookie
once across replicas. Pending parallel requests can retry with the replacement
cookie. The stateful store uses a nonexpiring in-process refresh lease, and
callers can bound the wait through the request context.

The BFF proxy uses `Options.ProxyBase` and `ProxyOptions` for its fixed
upstream, mount, prefix handling, request header allowlist and retry policy.
It drops the session cookie, proof and CSRF headers, caller authorization,
and connection-specific fields on every request. Repeated allowed fields
keep their order. `BoundedSessionStore.MaxAge` lets the handler reject a
browser cookie lifetime shorter than the store's advertised lifetime.

`bff.Handler.Protect` verifies a local request through the configured
resource reader and supplies `oauth2.RequestToken` to the application. An
explicit request credential goes directly to the verifier. Cookie-backed
calls require the configured CSRF header, and unsafe methods require the
trusted origin. `AttachToken` is available for other trusted middleware.
Both middleware paths share the proxy's refresh lease and support DPoP.

`bff.Handler` serves login, callback, session and logout under `/auth`.
The browser receives an opaque Secure, HttpOnly cookie with SameSite=Lax by
default. Applications may set `SessionCookieSameSite`. The pending cookie
uses Lax to survive the return from the issuer. For Strict sessions the
server records the previous session at login so the callback can replace it. With
server-side pending requests, the pending cookie also lists the digests of up to
three pending states and stays until they complete; between parallel Strict
sign-ins it names the session the last callback opened, which the next one ends.
The
callback is bound to the browser's pending cookie, PKCE state and original
session. By default the handler keeps up to 10,000 live requests in memory.
Replicas can share `bff.Options.AuthRequests` and `Sessions`. The request
store's `Take` must claim and remove a record in one operation across workers.
The client derives the storage key from the issuer, client ID, token endpoint,
redirect, browser binding and state. It verifies the stored binding, the
initiating issuer policy and the stored deadline before exchange. Set
`DirectClientOptions.AuthRequestTTL` for both the record and the pending browser
cookie. Older records retain the ten-minute deadline. `Options.MaxReturnToLength`
limits the browser continuation and defaults to 2048 UTF-16 code units. The PKCE
verifier is a credential: protect persisted records and keep them out of logs.
`DirectClient.AuthorizeStored` and `CallbackStored` expose the same flow
to applications that manage their own browser sessions. If an ID token is returned, the default handler verifies its
signature against the configured issuer's JWKS, the issuer and audience,
expiry, issued-at and optional not-before and access-token hash. The default
profile accepts ES256 and RS256 for this client as the sole audience. A host
may supply `ResolveUser` to obtain verified claims through UserInfo instead.

An explicit `InsecureLoopbackCookies` configuration uses unprefixed session
and login cookies on a loopback HTTP origin. Browser redirect URIs may name
localhost with the development option. Every outbound HTTP connection still
requires a literal loopback IP.

Browser cookie options include domain, path, name, and ephemeral browser
lifetime. Both cookies stay HttpOnly. Secure prefixes are validated against
the actual attributes. The encrypted stores check the full cookie name and
value before committing a replacement. `OnCallbackError` supplies a fixed
public description for a host-rendered refusal. Hosts can select the atomic
request store and login parameters per request.

The optional `/api` proxy attaches credentials only to a configured HTTPS
upstream and strips browser cookies and caller authorization headers.
The pinned upstream query wins over inbound values. The response preserves
repeated resource headers and rewrites Location and Content-Location under
the upstream base to the proxy mount. The handler strips hop-by-hop fields,
cookies and origin policy headers and keeps its no-store policy. The stateful session
adapter serializes refresh per session, gives the callback a temporary lease,
and enforces a maximum age against the original creation time. Public session
IDs used for account management are independent of the browser secret.
Logout locally destroys the session and requests revocation at the issuer.
GET logout requires same-origin browser provenance and redirects with 302.
POST requires the configured browser Origin and redirects with 303. The BFF
requires an `x-csrf` header for session reads and unsafe proxy or logout
requests carrying a session cookie. New cookies use the shared names
`__Host-oauth2_session` and `__Host-oauth2_login_state`. The new session cookie
lasts 14 days by default, subject to the session store's own lifetime. Sign-in records bind
the same-origin return path to their PKCE verifier. The proxy refreshes
within 30 seconds of expiry by default. RP-initiated logout is opt-in and
sends its hint only to an end-session endpoint on the configured issuer origin.

Set `BackchannelLogout` with a `bff.BackchannelLogoutStore` for the same
sessions to receive issuer logout at `POST /auth/backchannel`. The handler
bounds the form body before verification (64 KiB by default). The direct
client verifies the issuer signature, audience, logout event and time claims.
Applications may supply a verifier with their own replay policy. A session's
logout binding comes from its signed ID token, including when a custom
resolver supplies the displayed user. Stores match issuer and client first,
then SID if present, or subject otherwise. Revocation also invalidates an
outstanding refresh lease.

Set `EncryptedCookies` to store the session and pending PKCE records in
authenticated browser cookies. Supply a key ring and a `CookieUses` backend
shared by all replicas. The backend serializes uses of a ciphertext digest and
remembers spent digests until expiry. Session contents, refresh tokens and
PKCE verifiers stay in the cookies. `MemoryCookieUses` serves a single
process. Restarting it discards its spent digests. Use a durable coordinator
when replay protection must survive restarts. The original session creation
time bounds its lifetime across refreshes. The handler re-seals the cookie
after rotation and consumes the previous value. Issuer-initiated logout
requires the stateful store because it looks up sessions by issuer identity.

The pending cookie preserves an omitted `maxAge`, explicit JSON null, and a
numeric value including zero. The zero `RecordedMaxAge` identifies older
records that omitted the field. `NoMaxAgeRequested()` encodes explicit null
and `MaxAgeSeconds(0)` records a request for immediate reauthentication. `ScopeForwardedSet` records the difference
between a stored false and an absent scope-forwarding flag.

`bff.CookieKeys` opens and seals the TypeScript and Rust session and pending
request payloads. Supply older keys after the current one during rotation.
The handler's authoritative session store carries the atomic refresh and
revocation operations. Sealed-cookie payloads are available for applications
that own a different storage lifecycle.

### Browser password routes and imported credentials

`identity.NewHandler` mounts the password routes on a Go mux. Applications
can use `identity.NewService` with their own user store or implement
`PasswordAccounts` directly. The built-in service handles native password
checks, imported hash upgrades, sign-in throttling, lockout, address-bound
password reset and session-bound email verification. Its profile type for
these HTTP routes is `map[string]json.RawMessage`. Other service consumers
can choose a typed profile. A missing credential and a locked account perform
dummy hash work. Rejections default to a 250 ms minimum. The service measures elapsed time
with Go’s monotonic clock. A resolver for an unknown identifier must provision a
native credential that the service verifies on the locally resolved user.
The store compares both the old native credential and any imported hash on
upgrade. Losing a concurrent replacement requires verifying the winning
credential. A write error with an unknown commit outcome fails sign-in. The host establishes its own browser session
after signup or signin. The verification route takes the account ID from the
host session. An explicit public origin supports TLS-terminating proxies.
The handler accepts JSON and URL-encoded forms up to 64 KiB by default and
rejects ambiguous fields. Additional allowed browser origins are exact strings.

`identity.VerifyImportedPassword` verifies bcrypt, PHC scrypt and Argon2, and Django, PHC or passlib
PBKDF2 during migration. The pure-Go `argon2crypto` verifier supports
Argon2d, Argon2i and Argon2id versions 16 and 19. An omitted version means
16. Before allocating memory the verifier caps memory at 64 MiB, parallelism
at 16 lanes, iterations at 10 and total work at 256 MiB-passes. The PBKDF2 verifier accepts SHA-1, SHA-256 and
SHA-512, with a maximum of two million digest-block iterations, a SHA-512
iteration counting as two. New native
credentials use SHA-256. Applications can pass their own ordered verifiers
to `identity.VerifyLegacyPassword`. Only the first recognizer checks the
password. An application that declined the check before sending the password
can return `identity.ErrPasswordNotChecked` to release the lockout
reservation. A remote timeout counts toward lockout.

Register `identity.Argon2Verifier`, `identity.BcryptVerifier` or
`identity.ScryptVerifier` in the identity service's ordered verifier list to
check those formats and upgrade matching credentials on sign-in.

### Account protection

`identity.DefaultRateLimiter` uses fixed windows on an injected clock. The default
allows ten hits in fifteen minutes. The password handler's optional `RateLimit`
hook runs before the request body is read. A host can supply a trusted key to
`Require` and the handler returns HTTP 429 with the retry time.

`identity.DefaultAccountLockout.CheckPassword` reserves an attempt against the
server-resolved account before checking its password. The threshold attempt
can still succeed. An unchecked attempt against an active lock is released,
a verified login clears the count, and an ambiguous verifier error leaves
the attempt counted. The conditional lock checks that the threshold still
stands, so releases by concurrent requests cannot count the same attempt twice.
The memory adapters are bounded and process-local. Replicas can share the
same policy by supplying a common atomic store.

### Single-use identity links and email codes

`identity.TokenFlow` issues 32 random bytes as an unpadded Base64URL token.
Storage keys are SHA-256 hex digests. Inspection distinguishes wrong
purpose, expiry and prior use. Pending links can be replaced atomically for
one subject and purpose. The memory store refuses hash reuse and copies all
JSON data on both write and read.

`identity.EmailOTP` defaults to six decimal digits, five verification
attempts and a ten-minute lifetime. The delivery callback receives the raw
code and issuance ID. If delivery fails, Go invalidates that ID, preserving
another send that completed in the meantime. Verification compares the
reference code hash after atomically reserving an attempt. Consuming a code
also retires older codes for the same email and purpose. The memory stores
keep historical records for inspection and are intended for development.

### Registered owners and password users

A client registry returns the optional resource owner in `RegisteredClient.Owner`
with the application client. The client-credentials grant passes that user to
scope, resource and expiration policy and stores the same subject with the access
token. For an ownerless registration, a signed access token uses the client ID
as its subject and introspection omits the optional user subject. The grant
rejects an empty user ID or one registered to any client before issuing a token.

`UserService` supports ID lookup and password authentication. A password grant
can use it from its client-aware `Authenticate` hook. The `oauthtest` package
provides an immutable directory for both services. It validates their shared ID
namespace at construction, keeps salted credential hashes and preserves the
application models for policy hooks and stored-token lookups.

### Grant names

`GrantType` is a comparable Go string type with six named constants.
`ParseGrantType` accepts a nonempty sequence of visible ASCII bytes. An
extension retains its exact spelling and can be compared directly with a
parsed value. Client registration, grant dispatch, metadata and resource
policy use this type. Invalid stored names fail the registration load. A
missing token request parameter yields `invalid_request`, while a present
malformed or unsupported name yields `unsupported_grant_type`.

### OAuth scopes

`Scope` is an immutable, ordered set. A syntax error from a parser or storage decoder is `ErrScopeSyntax`. Request parameters with that error receive `invalid_scope`. Storage failures receive `server_error`. Use `ParseScope` for an OAuth scope
string or `NewScope` for individual tokens. Its zero value represents omission.
An explicitly empty scope is present and serializes as the empty string.
`Contains` and `Equal` compare membership, and `Tokens` returns a copy in
first-seen order. Union, intersection and difference preserve that order.

The direct client, grant subjects, policy hooks, token readers and consent
use this value. An issuer policy can expand a machine or password grant at
issuance. Consent, device approval, refresh and delegated exchange remain
bounded by the permissions already approved. Resource handlers default to
exact containment. A resource with a permission hierarchy can supply
`ScopeRequirement.Satisfies`, which runs after credential verification. A handler can apply the same predicate to another required scope with `ResourceServer.HasScope`.


### Store contract fixtures

The native `oauthtest/tenant` fixture serves an HTTPS-origin-bound
`http.Handler` and an in-process HTTP client. It issues signed or opaque
credentials, enforces registered machine scopes and checks memberships and
resource permissions against current state. Tests can remove a membership or
deregister a permission while a credential is live. Signed claims remain a
snapshot of the original issuance.

Application identity stores implement `identity.UserStore` with their own
profile and user types. A password reset commits the native credential, imported
hash removal and session revocation together. `contracttest.IdentityUsers`
accepts application-owned fixture setup, including a fault at each reset write.
The Go suite uses SQLite transactions and triggers to check rollback and races.

`NewSQLiteAuthRequestStorage` uses a caller-owned SQLite database (3.35 or
later). Replicas sharing a namespace can redeem a PKCE record once with
`DELETE … RETURNING`. Configure a busy timeout on each connection and restrict
access to the database and its journals. `ForUser` provides a private namespace
whose Clear cancels that user's sign-ins. Shared Clear prunes expired records.
The SQLite driver used by the race suite is a test dependency. Applications
choose their own driver.

`NewSingleCodeOTPStore` replaces the previous active code for an email and
purpose on every successful create. `NewMemoryOTPStore` keeps the original
multiple-active-code behavior. The Go kit checks both profiles, including the
case where delivery of a replacement fails and its predecessor stays retired.

### Passwordless sign-in and account unlock

`Service.RequestSignInLink` delivers a single-use token to the address read
from the user store. Keep the nonce from `NewSignInLinkBinding` in the
requesting browser's protected cookie. The email carries its SHA-256 binding.
Redemption checks the stored address and binding before consuming the token.
The same address check protects account unlock. A sign-in code issued by
`Service.RequestSignInCode` also carries the local user ID on its OTP record.
Adapters must preserve this field so a reassigned address cannot transfer an
outstanding code to a different account. The standalone email/purpose OTP
operations use an empty subject. The application establishes its session and
applies MFA after successful redemption.

### Optional identity checks

`IdentifierLookups.Resolve` performs one lookup on the trimmed input.
`RecentlyAuthenticated` uses the supplied current time and rejects future
timestamps. `VerifyCaptcha` and `NewBreachedPasswordValidator` default to
refusal when a configured provider is unavailable. TypeScript defaults to
allowing degraded checks. Set `AllowOnOutage` to select that behavior in Go.
A rejected challenge always fails. The password range lookup uses HTTPS,
disables redirects, requests padding and sends only the five-character hash
prefix. Its outage observer receives no password or digest.

## Direct device authorization

`DirectClient.StartDeviceAuthorization` returns the user instructions, the
minimum poll interval and expiry derived from the injected clock.
`PollDeviceToken` returns credentials to the caller. It handles RFC 8628
pending and slow-down responses, retains the increased interval for later
polls, and stops at expiry or cancellation. Tests can supply a wait function
that advances their clock.

## External identity providers

`identity/external.Flow` drives a provider using the injected clock. Store the
returned transient in the browser's authenticated session or a sealed cookie.
The transient uses the TypeScript JSON shape. The Go authorization hook receives
only the S256 challenge. The private verifier goes to the exchange hook.
Callback processing rejects expired and future records, ambiguous parameters
and missing bindings before exchange. A provider must validate the response
issuer before redeeming the code and verify the OIDC nonce when requested.
The account key is the pair of provider ID and subject.

The OIDC and Google connectors verify the ID token signature with the issuer's
JWKS, require the expected nonce and check issuer, audience and expiry.
Applications can explicitly allow a provider's cross-client authorized party
while retaining the audience check. Optional userinfo contributes profile
fields only for the same subject. A replacement email needs its own verification
claim. The direct client's default ID-token verification requires a sole audience.

`external.NewOAuth2Provider` exchanges the code and optionally loads a user
profile over HTTPS. Applications can inject an HTTP transport and a profile
mapper. Provider requests refuse redirects and bound response time and size.
Without a userinfo endpoint the mapper receives the token response directly.
It explicitly chooses any fields to retain in the public profile. The Discord
preset supplies its registered endpoints, default scopes and profile mapper.

The GitHub preset requires S256 and retains the numeric user ID as an exact
decimal string. It chooses a primary email, then a verified email, then the
first listed address. A public profile email remains unverified when GitHub
does not grant access to the email endpoint.

`external.NewAppleClientSecretFactory` validates the PKCS#8 developer key at
construction and shares one signed assertion across concurrent exchanges.
Lifetimes and renewal windows use whole-second Go durations. An injected
clock governs renewal and prevents reuse of a future-dated cached assertion.

A native application can use `bff.NewClient` with its own cookie jar.
`Session` returns a signed-out value and an error on transport failure,
and `RenewSession` probes quietly. `Do` sends the custom CSRF header only
to the configured origin. Login and logout return navigation URLs. Keep a
separate client and jar for each user. Both the handler and client accept
`bff.Paths` and `bff.CSRFOptions` for matching endpoints and header policy.

Import `github.com/udibo/oauth2/go/bff/bfftest`. Use `bfftest.TestSessions{Handler: h}` to seed browser tests with the same
session store and clock as the live handler. Its methods take and return
`*http.Cookie` for use with `Request.AddCookie`. After forcing expiry,
use the returned cookie because a sealed session rotates on update.

Use `bff.SafeReturnTo` for an application-controlled fallback and
`bff.LoginContinuation` to resume an in-flight authorization request with
its original state. The default limit is 2048 UTF-16 code units. The BFF
also rejects fragments, encoded path separators that could produce a leading
double slash, and decoded controls in the return path it persists.

Run `udibo-oauth2 idp dev --port 0` to start a development issuer on a free
loopback port. It prints its address and accepts the reference JSON seed format.
Use `IDP_ADMIN_TOKEN` for the admin API and `IDP_SIGNING_KEY` to retain the
same signing keys across restarts. The browser login requires the seeded
password. A test runner can create sessions or mint tokens with its admin
credential. Reset discards outstanding credentials while retaining the keys.
Browser callbacks registered on localhost are exact, including their port.
On interrupt or termination, the CLI stops accepting requests and waits up to
five seconds for active requests. A second signal terminates the process.

Build the Go operator CLI with `go build ./cmd/udibo-oauth2` from the module.
`oidc keygen` emits one private JWK on standard output. `oidc rotate`
accepts a single private JWK, a list of current keys, or a set with current
and previous keys. Select the longest token lifetime with `--token-lifetime`
in seconds. Use `--out` for atomic file replacement or `--stdout` for a
pipeline. Writers serialize with an exclusive adjacent `.lock` file. If a
process is killed during rotation, check the key set and remove the stale
lock before retrying. Every instance must finish switching to the new key
before the previous key's retention countdown starts.

An application can set `Actor` on `AuthenticationResult`, `AuthorizationApproval`, or a directly issued `AuthorizationCode` to identify a delegate acting for the user. Each of up to eight levels needs a subject and client ID. The issuer snapshots the chain, removes `offline_access` before saving the code, and checks that storage preserves the actor before returning a code or token. Delegated sign-in cannot issue a refresh token. The access token, ID token, introspection response and UserInfo response carry the verified actor.

Database adapter authors can run `contracttest.IndependentCodeExchange`, `IndependentDeviceCodeExchange` and `IndependentRefreshRotation` with an opener for their backend. Each suite closes the connection that wrote the parent before testing another worker's claim, then races eight separate connections. Go's CI exercises these contracts against a SQLite test fixture.

By default Go requires PKCE for both public and confidential authorization-code clients, as TypeScript `requirePKCE` and Rust `with_require_pkce` do. A confidential registration also authenticates at the token endpoint. `AuthorizationCodeGrant.PKCEOptional` allows only a confidential client to omit `code_challenge` when the server can issue a signed ID token. The client must request and receive the `openid` scope, send a fresh `nonce` with the authorization request and verify it in the signed ID token before using any token. A `code_challenge_method` without a challenge is still refused, and a code issued with a challenge still needs its verifier. The development provider maps `"requirePKCE": false` to it. v0.1.0 shipped without the opt-out ([release decision](https://github.com/udibo/oauth2/issues/613)).

For configurable authorization-code generation, pass an
`AuthorizationCodeIssuer` to the grant. The default generates an opaque,
random credential using the server clock and a ten-minute lifetime. Issuing
the value and storing the approved record are separate operations. An
expired or empty result fails before the store commits.

`NewResourceHandler` accepts a fixed token reader or a per-request resolver.
Use `ResourceServer.Authenticate` to receive the verified token or an OAuth error carrying the challenge. `Protect` runs the same check as middleware. Deployments that rewrite paths can set `ResourceServerOptions.DPoPURL` to resolve the public target per request. An empty target fails verification.

Set the DPoP origin from trusted application configuration. A form-encoded
POST may carry a bearer token within the configured byte limit. The route
can read the original body. An explicit Authorization field must be valid.
The BearerHandler and DPoPHandler convenience functions accept headers only.

Set `AuthorizationServerOptions.Endpoints` to mount issuer routes at custom
paths or publish a trusted absolute endpoint URL. The same resolved URL
drives discovery, DPoP verification and the UserInfo audience. The server
copies the configuration at construction. Relative paths are served
relative to the handler mount; a host with an issuer path prefix can mount
it with `http.StripPrefix`.

For request-specific issuers or services, mount an `AuthorizationServerResolver`
as an HTTP handler. It selects one configured server for the whole request.
The application supplies the trusted tenant lookup and can reuse servers.
Resolving an unknown tenant to a nil server fails closed.

Pass `ApplicationClient` to application code that can use either a direct
session or a BFF cookie. For a direct client, bind the per-user session with
`ClientSession.ApplicationClient` and complete the redirect with
`CallbackResult`. The result carries the continuation saved before navigation.
The direct adapter verifies ID-token claims before returning a user and
sends protected requests only to its configured resource origin.

Direct clients can pin each protocol endpoint separately. A fixed authorization
endpoint requires the configured issuer in the callback by default. A host that
knows the provider omits the RFC 9207 parameter may explicitly configure that
policy. A supplied issuer must always match the saved request. `UserInfo`
requires a subject and compares it with the verified ID token when present.
Protected requests can answer one DPoP nonce challenge with a fresh proof when
their body is replayable.

Custom grants receive `ServerServices`. `ResolveGrantScope` applies the
application's scope policy. `GenerateToken` uses the configured policy and
generator, caps both credentials before signing and returns them unsaved.
Use `GrantRequest.PrepareResponse` before committing the complete token in
the appropriate atomic store operation. `NewJWTTokenGenerator` supports
resource-specific audiences, per-client signing algorithms, recorded
authentication evidence, application claims, lifetime and size limits.

The tenant fixture runs authorization code and refresh on its in-process HTTP
transport. `Tenant.SignInAs` selects a test user. The authorization request
can select a member organization by ID or slug. A first-party credential
belongs to a login session. A third-party credential records its origin and
survives the session ending. The account session routes list, revoke and
protect the current session using the presented credential.

The tenant's organization and account management routes use credentials from
the same issuer as the application under test. Organization membership and
application roles are separate. An addressed invitation requires a verified
email match, and an outstanding offer grants no permission. The tenant
interoperability test runs the reference application's complete tenant contract
over HTTP, including refusal, revocation and session cases.

To run the same tenant suite against a Go adapter, call
`contracttest.Tenant(t, fixture, options)` with a registered client and the path
to the reference implementation's `typescript/` directory. Install its locked
Node dependencies first. The kit serves the Go handler on a test-only loopback
listener and runs the original assertions in Vitest. It includes the adapter
in the Go module and rejects failed or skipped cases.

A `SigningKeyProvider` returns an immutable `SigningKeys` snapshot. Use
`NewKeyedAuthorizationServer` to bind the snapshot to one complete HTTP
request, including discovery, JWKS, token generation and grant processing.
The builder retains the application's stores across rotations. A failed key
lookup refuses the request. Standalone JWT generators accept the same
provider. `PublicSuffixListInfo()` names the bundled Public
Suffix List snapshot, which `node scripts/public-suffix.ts` copies from the
TypeScript package.

Introspection and JWKS readers accept a `ClaimProjection` when application
models need verified extension fields. The reader checks each model ID against
the original claim. Each callback gets its own copy. The introspection reader
bounds the HTTP call to five seconds and 64 KiB by default. Configure its
`Timeout` or `MaxResponseBytes` to use another positive bound.

A direct client holds a validated discovery document until the exact expiry
reported by an external cache. Concurrent callers share one resolution.
Use `DiscoveryNeverExpires` for an explicitly unlimited cache lifetime.
`MemoryDiscoveryCache.Clear` drops retained entries and leaves callers
already waiting on a load attached to it.

Identity store authors can run `contracttest.RevocableSessions` and
`contracttest.ListableSessions` independently. A `SessionFixture` seeds
application-owned display IDs and reports whether their credentials are still
live, including revoked, expired and idle-timed-out states. The BFF contract
uses the same suites with its native cookies and public session IDs.

Set `passkey.Options.UserVerification` to `passkey.VerificationRequired` to require user verification at registration and sign-in, including for previously registered credentials. The default is `VerificationPreferred`. For an embedded ceremony, configure the exact serialized embedding origins in `TopOrigins`; the ceremony itself must still match a relying-party origin. Both ceremonies enforce the 2048–8192-bit bounds on RS256 credential keys.

Use `errors.Is(err, oauth2.ErrPrivateNetworkRefused)` to recognize a connection blocked by `DirectClientOptions.DisallowPrivateNetwork`.
