# Ruby implementation decisions

Follow the [shared porting standard](../PORTING.md) and [tracking issue](https://github.com/udibo/oauth2/issues/711).

| Decision | Reason |
| --- | --- |
| Ruby 3.4+, synchronous duck types with RBS | Integrates with threaded Ruby servers. Cancellation outside StandardError propagates. |
| Four gems with one VERSION and development lock | Identity, testing and Rails have different dependency needs. |
| The development Gemfile pins HTTP Error by commit | Reproducible installs while the registry package is unavailable. Replace the pin and gemspec constraint before release. |
| Railties and Action Pack come from the host Rails application | The adapter loads the host framework and names the gems to install when absent. Pulling Railties into every consumer would install framework tooling, including RDoc, outside the shared runtime license allowlist. CI exercises both host configurations. |
| Frozen Scope with Enumerable and string JSON | Iteration preserves insertion order. Equality and hashing use set membership. Parsing raises ArgumentError so the caller can distinguish corrupt storage from invalid requests. |
| Secret holds a frozen copy in a closure | A reflective dump of instance variables sees a Proc. Marshal refuses it and YAML serialization raises. Compare fixed-size digests with OpenSSL and reject empty credentials. |
| GrantType.parse is the only constructor | Named cases cannot be recreated as extensions. |
| ABSENT and nil | Preserve omitted and explicitly null protocol members separately. |
| Error catalog generated from errors.yaml | The installed gem has no dependency on repository paths or a YAML reader. Preserve only allowed headers. Convert upstream and unrelated exceptions at the outer boundary. |
| Millisecond stored deadlines and whole-second JWT comparisons | The caller passes the time read from its clock, preserving fractional NumericDate values. |

## OpenSSL capability probe

Ruby 3.4.8 linked to OpenSSL 3.5.7 generated ML-DSA-44, ML-DSA-65 and
ML-DSA-87 keys, signed with a nil digest and verified with public keys
reloaded from DER. Calling PKey#oid on the 65 key raised ArgumentError.
Feature detection must exercise signing and verification. This probe does
not establish JOSE support or enable an algorithm by default.

## JOSE

The signing set follows TypeScript's `server/signing-keys.ts`. ES256 and
RS256 are portable. Requesting an ML-DSA algorithm explicitly imports its
32-byte seed using PKCS#8 and verifies a signature against its public half.
A missing provider rejects configuration. The resource profile additionally
supports ES384, ES512, RS384, RS512 and the three RSA-PSS variants. The
algorithm argument comes from trusted configuration. Generic JWT checks
do not establish issuer, audience, subject or token use.

Private JWK JSON and compact tokens use Secret. Public exports select only
the required key fields and public metadata. RSA size is measured in bits.
The OpenSSL adapter converts ECDSA integer pairs between DER and JOSE's
fixed-width encoding.

## URI handling

Ruby's URI parser does not preserve every spelling allowed by RFC 3986.
Resource indicators therefore use a syntax check and retain the exact input.
Loopback comparison reads the raw authority and permits only a canonical
decimal port to differ. Wildcard redirects require an explicit public suffix
checker. The optional checker uses the TypeScript ICANN and private suffix
snapshot. Regenerate it with `ruby scripts/public_suffix.rb`.

SimpleIDN supplies Punycode conversion for wildcard hosts. Ruby rejects
control characters and non-round-tripping A-labels. The wildcard matcher
currently requires an ASCII URI and compares paths as written. Full WHATWG
normalization beyond the shared vectors remains pending in #711.

## Direct client

A DirectClient holds one session. A mutex protects one-time state consumption
and credential replacement. Requests through the same session serialize,
including refresh. Discovery caches can be shared across sessions. The
transport limits concurrent workers and joins each with a deadline covering
DNS, connect, headers and body. Net::HTTP receives the checked address
through ipaddr, so TLS still checks the original hostname.

The client harness enables HTTP and private networks for the local runner.
Production callers must enable each separately. Use device_poll for a single
request or poll_device_token for automatic scheduling. The optional Ruby
block receives the wait in seconds outside the session mutex so a scheduler
can advance a manual clock or cancel. A pending poll checks the original
token snapshot under the mutex before each retry to avoid overwriting a
newer login. Provide auth_request_storage and refresh_token_storage explicitly
for sign-in, as in Rust. Keep one live DirectClient per session. The access
and refresh stores are loaded at construction and updated under its mutex.
Separate stores cannot commit atomically across processes. The client clears
both on a failed write. DPoP sessions cannot resume with a newly generated
proof key.

## Resource and authorization servers

| Decision | Reason |
| --- | --- |
| ResourceServer authenticates a Request or yields the token to a block | A block can return the application response without exposing credentials to Rack environment keys. |
| AuthorizationServer resolves services and grant slots in its constructor | A missing code exchange, device exchange or rotation operation fails before traffic reaches the server. |
| Client authentication returns a client and method pair | A registration can allow Basic and POST. Replay and public client checks depend on how this request authenticated. |
| A login callback returns a decision with string keys | Claim names and the difference between omitted and explicit fields survive the application boundary. |
| An extra grant maps its unique grant type to a callable | It receives the authenticated client, authentication method and parameters, and supplies a user for the same issuance pipeline. |
| The HTTP boundary uses generated protocol tables | The gem works outside this repository. CI checks the tables against the shared YAML files. |
| Both harnesses use a loopback Puma listener inside Minitest | The Node runner exercises the real Rack adapter and its work counts towards Ruby coverage. |

The server harness refuses deterministic randomness and unsupported seed
options. The current implementation serves the shared server scenarios.
Custom endpoint paths, framework integration and the full set of provider
extension points still need work. The in-memory stores are test doubles.

## Browser sessions

| Decision | Reason |
| --- | --- |
| Bff wraps one DirectClient per session | Session credentials and refresh locks stay separate. A shared discovery cache coalesces metadata requests. |
| The origin is mandatory | Redirects and logout provenance checks use the configured scheme and authority, independent of Host. |
| Default to bounded process-local sessions | Credentials stay on the server. Per-session locks serialize refresh and logout. |
| A cookie secret selects AES-GCM storage | The authenticated records carry the TypeScript and Rust wire keys. The issuer, application and origin separate the derived keys. |
| Back-channel logout requires server-side sessions | A receiver needs to invalidate sessions by OP subject and session id. A browser-held cookie cannot provide that index. |
| The proxy rejects ambiguous paths before URL construction | URI normalization could erase traversal evidence before the upstream boundary checks it. |

In-memory session state and replay protection have process scope. Encrypted
cookie sessions can be restored by other workers given the same secret and
context, but do not coordinate concurrent refresh across workers. Use one
process for this implementation pending shared store support.

## Identity credentials

| Decision | Reason |
| --- | --- |
| Native password credentials hold a salt, a Secret digest and the work factor | Old records without parameters use the legacy work factor. A successful login can request rehashing without retaining a password. |
| Load bcrypt and argon2 when selecting an import verifier | Users of native PBKDF2 need no native extension beyond OpenSSL. Both optional integrations run against the shared vectors in CI. |
| Write an explicit version 16 when an Argon2 import omits its version | The optional gem otherwise rejects the reference implementation's older encoding. |
| Bound imported work factors and use a nonblocking SizedQueue | Malformed parameters cannot request unbounded work. Capacity refusal is distinct from a wrong password. |
| Use Secret for authenticator keys, enrollment URIs, codes and recovery hashes | These values are credentials or can carry credentials. The verifier returns the matched step or index for atomic consumption. |

The legacy format comparator follows the shared vectors, including foreign
formats that encode an empty password. Application authentication must
refuse empty passwords before calling that low-level comparator.

### Account protection, MFA and mail

| Decision | Reason |
| --- | --- |
| Return a user or nil for password sign-in and raise Identity::Error for expected service errors | The application can give unknown and incorrect credentials the same answer. Only an outer identity error carries an HTTP status. |
| Take an elapsed clock separately from the account clock and pass seconds to the sleeper | Advancing an injected wall clock cannot bypass the failed sign-in floor. Ruby sleep takes fractional seconds. |
| Use integer epoch milliseconds for lockout, OTP, token-flow and rate-limit records | The stores need exact boundary comparisons and portable conditional writes. A per-store mutex protects compound operations within a process. |
| Offer MailService as a subclass of Service | Applications with no mail flows need only their password store. A mail-enabled application supplies delivery and can substitute durable stores. |
| Commit the confirmation step and recovery digests together | A failed enrollment cannot leave the account active without backup codes. The active secret also guards step advancement during re-enrollment. |
| Replace an email passcode on resend | An overlapping stale claim or delivery failure must leave its replacement intact. A historical test adapter exercises the additional multi-record contract cases. |
| Keep the account store in conformance only | Uniqueness, password replacement and session revocation must use the application's transaction. The contract kit accepts a fixture adapter with session setup, snapshots and a precommit failure hook. |

The identity test runs the shared sign-in, defaults, canonicalization, migration,
floor, lockout, rate-limit, MFA, mail, sign-in link and sign-in code areas.
It also runs external provider and passkey ceremonies through the same
identity harness. See VECTORS.md for the input inventory.

### Passkeys

| Decision | Reason |
| --- | --- |
| Decode bounded CBOR locally, retaining the original encoded COSE key | Authenticator data requires minimal encodings. The separate attestation envelope allows long-form lengths. As in Rust and Python, a malformed Firefox 117 map is refused. |
| Keep browser-facing keys as exact strings and store ceremony IDs as Secret values | The browser needs the options. The initiating session retains the single-use handle. |
| Use OpenSSL for Ed25519 verification and the core key importer for EC, RSA and opt-in ML-DSA | Trusted algorithms are set before registration. Strict DER round trips reject padded or otherwise ambiguous signatures. |
| Compare the previous signature counter and public key in the same critical section as the update | A stale assertion cannot advance a credential removed and replaced during verification. |
| Use the default JSON parser's object writer alongside its duplicate-key option | Ruby 3.4 ships JSON 2.9, which ignores the option. The object writer sees repeated names after escape decoding. This also protects discovery, token, proof and cookie parsing on that runtime. |

### External sign-in

| Decision | Reason |
| --- | --- |
| ExternalAuthFlow selects a connector by provider name | Applications can use discovery, supply a generic OAuth profile mapper, or select a built-in provider without adapting the HTTP or storage API. |
| Wrap the browser URL and serialized transient in Secret | The URL contains state. The transient contains the PKCE verifier and nonce, so only the application should persist it and release it to the initiating session. |
| Keep error messages fixed and inspect the outer error code | No provider text or credential enters the operator message. |
| Share discovery loads and serialize key refreshes per connector | Overlapping callbacks reuse one fetch. Unknown key IDs and failed loads cannot force another fetch within thirty seconds. |
| Preserve the signed email and verification pair unless UserInfo supplies an address | A new address requires its own verification flag. UserInfo cannot replace signed protocol claims and must name the same subject. |
| Generate Apple client secrets from a P-256 PEM through OpenSSL | Signing uses the injected clock. A signed Apple ID token is required even when no access token accompanies it. |

The identity runner now checks all 44 operations without an area filter.
The test HTTP adapter forwards only to the runner's configured loopback fakes.

### Authorization request storage

DirectClient owns a bounded MemoryAuthRequestStorage by default. Supply
`auth_request_storage:` for persistence and isolate its keys per client and
browser session. A callback always uses atomic `take`. Snapshot records use
symbol keys at this Ruby boundary, a wrapped `:code_verifier`, UTC `:created_at`
and a three-state `:max_age`. Only a missing key consults the callback fallback.
The contract opener receives a fixture and a block so connection-backed
adapters can release handles in ensure. The bundled tests use separate
delegators over one memory backend and make no cross-process durability claim.

### Server-side BFF sessions

`session_store:` accepts a store implementing the RBS session protocol.
The default store hashes cookie credentials and freezes nested session data.
A per-session mutex covers a fresh read and the proxied call because an
invalid-token challenge can rotate credentials during the call. Refresh
writes happen before the proxy retries. The lease belongs to the yielding
fiber and expires in ensure. Conditional deletion compares the credential
that actually failed. Sealed cookies remain a separate deployment mode.

### Permission checks

`Udibo::OAuth2.check_permissions` takes a Secret and a configured HTTPS
endpoint. A single string stays a string on the wire. Resource and answer
keys remain exact JSON strings. The result is an immutable hash limited to
the requested permission names, with upstream errors for malformed replies.

### Store transaction schedules

The testing kit reserves each presented credential before publishing under
the memory store mutex. The optional claim hook runs outside the mutex,
so a held claim cannot block an unrelated family. An exception releases
the reservation without spending the input. The contract fixture opens
independent Ruby handles over one shared backend. A durable adapter can
supply its own connection per block. These tests do not establish
cross-process durability for the memory implementation.

### Rails

One route helper mounts any core request handler. The public origin is
configured independently of inbound forwarding headers. The controller
filter rewinds the Rack input and requires every role and permission from
a trusted application resolver. The Railtie augments parameter filtering.
Endpoint failures log a fixed event through Rails.logger. HTTP exceptions
use the shared Action Controller renderer to preserve repeated fields.

### Development provider

The core executable loads the testing gem and Puma on demand. The provider
accepts numeric addresses or localhost, checks the bound address before
starting Puma, and prints only its issuer. It uses disposable memory stores,
automatic consent, exact client registrations and a single-use browser form
bound to the authorization URL. The OIDF profile explicitly opts into a
non-loopback listener inside its private Compose network.

### Hosted service test double

`Testing::FakeTenant` uses the real code grant, PKCE, token store and
introspection endpoint. A mutex serializes each simulated request with
fixture changes so a role removal takes effect on the next request.
The fixture indexes opaque browser credentials by digest and keeps
the organization selection with the original session across refreshes.
The application-facing handler has no seed route. Only the unpublished
loopback contract adapter accepts setup operations with a per-run key.
It calls the shared TypeScript contract directly so new cases run in Ruby.

### Application testing helpers

`MemoryAuthorizationServer` doubles as a DirectClient transport. It refuses
requests outside the fixture issuer and returns the same responses as its
core handler. The login hook defaults to no approval. Supply a callback to
simulate consent in a code flow.

`TestPasskeyAuthenticator` uses OpenSSL for real signatures. A mutex binds
each counter increment to its signature and snapshots expose only public
credential metadata. ES256 and EdDSA run against the identity gem in tests.
ML-DSA is opt-in on interpreters whose OpenSSL provider supports the key.

### Parser properties

Ruzzy is in a separate locked development bundle. Its native extension
requires Clang and changes Ruby integer operations during tracing. Each
target therefore runs in a fresh interpreter outside the application tests.
The ten targets cover the Rust format list, cookies and HTTP Problem Details.
Seeds contain synthetic values only. PR runs use a fixed seed and the nightly
workflow varies it by run number.

### Remote access token readers

The opaque and signed readers use application callbacks for the client
and optional user. Both preserve an immutable, string-keyed claims object
and validate actor chains and confirmation data before mapping a token.
The JWKS reader serializes refreshes per issuer instance, rate-limits
unknown-key requests and bounds stale key use during a transport failure.
HTTPS is required on remote reader endpoints. A combined reader chooses
one path from the access-token media type. It never retries a rejected
JWT through introspection.

## Export inventory

The generated map distinguishes a callable Ruby entry point from the place
where a TypeScript type is used. Options usually become keywords, records
become method arguments or return values, and callbacks are callables or
blocks. A mapping to a constructor identifies the integration point. It
does not certify field-by-field parity. Browser storage and JavaScript
framework plumbing stay with their host platforms.

The generator checks the TypeScript names against the reference. The docs
check resolves each Ruby constant, class method and public instance method
in the loaded gems. The generator rejects unmapped exports.

### Secret output in Rails and Ruby

Active Support reflects instance variables when a class does not supply
as_json. Return the same redaction string as JSON.generate. SQLite rejects
a Secret binding, and YAML and Marshal refuse serialization.

Udibo/SecretOutput checks direct wrappers, common credential readers and
local aliases in literal containers at JSON, form, formatting and logging
calls. The keygen command explicitly emits private key material to the
selected output stream. The cop cannot infer arbitrary application types
or follow mutation across calls. Review storage and wire boundaries by hand.

### Pending request persistence

AuthRequestRecord converts only the named string keys to Ruby fields.
It exposes both credentials only on the explicit storage path, preserves
null separately from a missing max_age, and retains nanoseconds in UTC.
The SQLite test uses disposable synthetic values to run the storage
contracts across independently closed and reopened connections. It is
a driver fixture. Use encryption for application storage.

### Authorization

Organization selectors are :any, { id: value } or { slug: value }. The
scope check stays on ResourceServer so its challenge can name the required
scope. Authorization#require! covers the remaining grants. Rails accepts
only recognized action filters in addition to authorization keywords,
so a misspelled permission option cannot silently remove a check.

### Browser continuations

Measure destinations in UTF-16 code units to match the TypeScript browser
limit. Interpret Ruby binary strings as strict UTF-8. Check the browser
pathname after processing backslashes and encoded dot segments while
returning the original safe text, so authorization parameters survive.

### Signing key providers

A static array configures one current key per algorithm. An application
provider supplies signing_algorithms, signing_key and public_jwks. The
rotating provider stores only public material for previous keys. Immutable
snapshots let a deployment change signing keys without mutating a provider
while requests are using it.

### Token generators

The server honors an explicit generator for every format. By default
opaque clients use TokenGenerator and JWT clients use JwtTokenGenerator.
The latter receives the stored expiry and bounds exp by its own lifetime.
Use access_token_claims to opt in to extra claims for a resource server.
The callback cannot overwrite the protocol claims. The shared harness
supplies the same scoped profile fields as TypeScript. Registration-time
size checks expose only algorithm names and byte counts.

### Optional identity checks

Validators receive Secret values. PasswordPolicy#check returns issues for
the form. Service uses check! to raise weak_password and keeps a validator
exception as a private cause. The range adapter sends only a SHA-1 prefix,
requires HTTPS and bounds the response. Its event omits exception text.

The Ruby port request requires fail-closed behavior. Both optional provider
adapters therefore default to fail_open: false. TypeScript and Python
default to true for provider outages. Set the option explicitly to get
the same outage policy across deployments. A configured CAPTCHA provider
never treats an absent token as an outage.

### Apple client assertions

AppleClientSecret is a callable factory for one Services ID. A Mutex
serializes renewal. Signing uses the injected clock, and the cache drops
an assertion if the clock moves behind its issue time. The external flow
also accepts an application-owned factory returning a Secret.

### Caller-managed token exchanges

DirectClient uses its configured issuer and redirect URI for every
exchange. Use callback to process browser input, including issuer and
redirect checks. Use exchange_authorization_code only after the application
has performed those checks. It consumes the pending record and shares
token verification with callback. Neither exchange method persists the
result. The frozen result keeps the recognized response fields under
:raw with credentials wrapped, and distinguishes an omitted refresh
token from a newly issued one. Pass the previous verified bundle on a
refresh to enforce subject continuity.

### Direct client sessions

The session snapshot uses symbol keys for Ruby state and exact string
keys for claims. Recheck a stored ID token against the issuer before
returning its claims. Logout returns a Secret or nil because an
end-session URL can carry an ID token. A storage failure is surfaced
after attempting all local clears and remote revocation.

### Client event delivery

Subscribe with a block and call the returned lambda to detach. Listeners
receive frozen event hashes after the session mutex is released so a
listener can inspect the same client. A fiber-local stack suppresses
recursive delivery to a listener already on the stack. Independent calls
can notify the same listener concurrently. Use thread-safe listeners and
avoid logging the event, which may contain application exceptions.

### Authentication freshness

AuthenticationRequest reads the same string-keyed parameters as the
login callable. The login record carries auth_time, acr and amr alongside
the user ID. Only the literal true counts as reauthentication. The
conformance fixture supplies its default sign-in time using its manual
clock, as the TypeScript harness does. Production requires a recorded
time whenever the client requests max_age.

### Consent

An application can supply a separate consent callable or include the
approval in its login record. Explicit consent sees the scope after token
policy and can only narrow it. Both callbacks may return a Response to
pause for interaction. The same callbacks serve Rack and Rails.

### Client authentication

AuthorizationServer#authenticate_client parses a core form request and
returns a frozen pair of the registered client and the method actually
used. A repeated client ID alongside Basic must agree. Reject combinations
of Basic, body secret and assertion authentication before calling the
client service. An empty password cannot count as proof and follows the
public-client path with no secret.

### Local authorization server transport

Use AuthorizationServer#local_transport to connect a client to an
in-process issuer without a loopback socket. It checks the configured
absolute endpoint and method, excludes browser interactions and limits
response bytes. In-process service callbacks own their deadlines. The
transport never contacts another origin or interrupts a running callback.

### Refresh revocation

Revoke the live credential atomically. If rotation won the race, look up
the predecessor and revoke its family only when the client matches and
the predecessor carries a rotation timestamp. The three notification
callables receive frozen hashes after revocation. Their failures do not
change the fixed response. Optional replay grace checks both clocks and
requires a live successor.

### RP-initiated logout

Use end_session for a context-aware callback and logout for an existing
zero-argument cleanup callable. The callback may compare the verified
subject to the current session. The ID token hint may be expired. Only
this hint path reads a signature-checked payload without an expiry
decision. Access, ID and back-channel logout token validation continue
to check expiry. A refusal suppresses redirect state and all cookies.

### BFF forwarding

The default proxy header list matches TypeScript. A custom list replaces
it. The forbidden field set and fields named by Connection still take
precedence. Header names are copied, normalized and frozen at construction.

### Session replacement at sign-in

A Strict session cookie stays off the cross-site callback. The pending
request records the session the browser held when it signed in, and the
login-state cookie names the session the last callback opened while other
sign-ins are pending. The next callback ends both. A pending request
adapter must keep `replaces_session`. A sealed session cookie has no
stored session to end and records nothing.

### Browser session persistence

| Ruby choice | Reason |
| --- | --- |
| `SessionRecord.stored` and `.restore` use the shared camelCase storage format. | This keeps exact JSON names and epoch milliseconds across cookie readers. Use the stored form only inside an encrypted boundary. |
| `BrowserCookies` derives separate session and pending-request keys. | A BFF rotates both purposes together. The first key seals and older keys only read. Ruby retains its minimum of 32 bytes per key. |
| Store and cookie options take positive whole seconds. | This matches Rack cookie units. A server session expires from creation. Stateless cookies expire from sealing and cannot be revoked by back-channel logout. |

### BFF routing and logout

Rack matches the full configured path for each route. There is no router prefix
to strip. A custom CSRF header must use an X- name outside the forwarded family
so a simple cross-origin request cannot provide it. Supply a Secret to pin its
value. The proxy always removes this header before sending requests upstream.

Enabling back-channel logout always checks the token identifier for replay.
A single-process store is the default. Pass a shared atomic replay_store when
running more than one process. Keys bind the issuer, client and identifier.
This is stricter than deployments that enable logout without a replay store.

### Identity mail primitives

Use `TokenFlowService#status` for non-consuming inspection. Ruby's `inspect`
stays a zero-argument diagnostic method. The public `EmailOtpService#request`
uses a delivery block and revokes only its own record if the block raises.
The higher-level mail service throttles before account lookup, so it uses one
limiter there and skips the inner request throttle.

### External providers

A provider object supplies an authorization endpoint, default scopes and
PKCE and nonce settings. Ruby constructs the authorization URL so the
provider never receives the code verifier before the callback. The adapter
owns the exchange and verification of the resulting identity. Use the
built-in OpenID Connect provider for signature and claims verification.
A generic OAuth profile mapper gets keyword arguments `profile:` and
`tokens:`. The latter keeps standard credentials wrapped as Secret values.

### Delegation

The token exchange policy takes one frozen context hash, replacing the
initial two-argument callback. This lets an application authorize the
actual actor and resource. Only a literal true grants delegation or
impersonation. The observer receives a separate event without token
objects or raw exception messages.

Identity::Routes accepts form strings and JSON strings for the identifier,
email, password and token. The TypeScript adapter coerces other JSON values
to strings. Ruby rejects those inputs to avoid treating an object, number
or boolean as a credential. The Rack adapter takes a trusted public origin
so request headers cannot change its same-origin comparison.

For browser sign-ins the auth_request_storage factory receives the core
request. Its store atomically saves and consumes browser-bound records.
Create a separate factory for each BFF so clients have independent
capacities. MemoryBrowserRequests digests both keys and returns a fresh
cookie for unrecognized browsers. Cookie storage remains a separate
mode. The session store needs logout only for back-channel logout.

### Local resources

AuthorizationServer#protect delegates to the resource server used for
UserInfo. Bff#protect accepts that server or a ResourceServer for a
co-located API. Explicit Bearer credentials take precedence. For cookie
authentication the BFF checks CSRF, refreshes within the session lease,
then releases the lease before calling the application block. Only the
internal authorization request carries the session access token.

### Request resolution

AuthorizationServer.resolve takes a block and returns a request handler.
Its block selects one previously constructed AuthorizationServer, keeping
the grant and service checks at construction. Static configuration belongs
only to AuthorizationServer.new. This prevents combining a resolver and a
static fallback. The handler rejects an absent or invalid result, converts
only the outermost StandardError and never changes another request's
issuer, keys or stores.

### Server-side BFF client

Ruby follows the Python and Go clients for server-rendered applications.
BffClient is scoped to one user and one origin. It stores only the BFF's
session and login-state cookies with Path=/ and Max-Age, applies Secure
and host constraints and serializes updates. It does not implement a
general browser cookie jar. The server client posts logout itself and
wraps the redirect in Secret because it may contain an ID token hint.

### OIDC issuance

The claims callable receives the user, scope and the frozen authentication
context. Its result has string keys. The signing path takes nonce, acr
and auth_time from the authorization flow and subject from the user.
Set require_oidc to catch a missing key provider at construction. An
over-budget initial ID token prevents the commit. A refresh omits an
over-budget ID token and reports a fixed message through logger.error
or Ruby's warning stream. A reporting failure cannot change the answer.

Rack::Protection owns the shared Rack and Rails authorization path. It
wraps the bounded request bytes in StringIO so a non-rewindable Rack 3
input remains readable by the application. It returns downstream response
bodies unchanged and lets the host handle downstream exceptions. Pass
scope_satisfied to ResourceServer to customize scope satisfaction. Only
a true result authorizes the request.

### Rack and Rails authority

Both mounts use `Rack::Endpoint`. For authorization servers the Host
field must name the configured authority. DNS case and an explicit
default port do not change it. The configured scheme survives TLS
termination. Proxies must preserve Host. A directly mounted `Bff`
instead ignores Host for routing and builds callbacks from its fixed
origin, as required by `bff.origin.configured-redirect-uri`. Applications
using the lower-level `Rack.request` conversion own the dispatch check.

### Active introspection answers

As in TypeScript #1100, caching is opt-in and bounded by both elapsed
and wall time from the start of the request. The SHA-256 key indexes a
deeply frozen JSON answer. Ruby can safely reuse this immutable tree
instead of parsing a serialized copy on each hit. The transport enforces
the byte limit before parsing. Recheck the encoded size after numeric
normalization before retaining an answer. The mutex protects lookup and oldest-first
eviction only. Application mapping runs for every request.
