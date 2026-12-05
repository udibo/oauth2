# Porting OAuth2 to Go

The module path is `github.com/udibo/oauth2/go`. It supports Go 1.26 and later.
The current revision contains the first foundations for the client and resource server.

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
| The HTTP error dependency uses an untagged Go pseudo-version. | A clean consumer can resolve the exact implementation via Go modules. A local workspace override is optional. |

The `oauthcrypto` package uses Go’s standard library for HKDF, AES-GCM, PBKDF2 and SHA-256. `cipher.NewGCMWithRandomNonce` generates the 12-byte nonce and places it at the start of each sealed value, matching the shared wire format. JWK thumbprints use only the public members required for the key type.

## Verification

Run these commands from `go/` with shell pipeline failure propagation enabled.

```sh
set -o pipefail
go vet ./...
go test -race -json ./... | go run ./internal/contractcoverage
go mod verify
```

The parity inventory uses the shared scenario ledger in `conformance/expected-failures/go.json`, the Go contract ledger and the [vector inventory](VECTORS.md). The [Go tracker](https://github.com/udibo/oauth2/issues/419) records the work for each gap.

## Direct client and protected resources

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
Form and query credential transport are tracked
in the Go plan.

The interoperability tests run the shared resource bearer scenarios with Go
serving the protected resource and TypeScript issuing and introspecting its
tokens. They also use a fresh machine token at both implementations. Install
the locked dependencies in `typescript/` and `conformance/runner/`, then run
`go test -count=1 -race -tags=interop ./interop` from this directory.

For the authorization-code grant, keep the `AuthorizationRequest` returned by
`DirectClient.Authorize` with the initiating user's session. Its callback
checks redirect URI, state, issuer and the ten-minute lifetime, then atomically
consumes the PKCE verifier. Copies share that single-use state. This request
handle lives in one Go process. The caller owns token persistence and refresh
serialization. `Refresh` returns the rotated token or retains the old one when
the issuer omits its replacement. `DoBearer` requires a trusted resource origin
chosen by the application. It checks the request against that origin before
attaching the credential. A successful callback supplies OAuth credentials.
Applications that establish OIDC identity also need ID token verification.

The JWKS reader uses go-jose v4 for asymmetric signature verification and
accepts ES256 and RS256 by default. It requires the RFC 9068 access-token
profile, the issuer and the resource audience. A valid signature is checked
before any model lookup. The reader refetches the key set after 30 seconds
using the injected clock. Unknown key IDs share that cache, bounding issuer
requests during rotation. A failed refresh reaches the caller as an
operational error. RS256 signing accepts crypto.Signer for hardware-backed
keys and uses the reference member ordering for deterministic shared vectors.

DPoP uses a P-256 signing key supplied by the application. Proofs bind the
method, public URL and, for resource requests, the access token. The resource
handler builds the expected URL from its configured public origin and checks
the embedded key against the token confirmation before spending the proof.
The token client retries a nonce challenge once with a fresh proof.
Server-issued nonce policy and proactive nonce caching remain open in #424
and #425.

With `DisallowPrivateNetwork`, the built-in transport checks the resolved
peer during dialing and connects directly. Applications using a custom
transport own its network policy. `DoResourceWithRefresh` makes one retry
for a replayable request after a matching invalid-token challenge and returns
the updated credential to the session owner.
