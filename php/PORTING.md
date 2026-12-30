# PHP port decisions

These decisions implement [the cross-language standard](../PORTING.md) and
[the PHP plan](https://github.com/udibo/oauth2/issues/664). They describe the
target API. See [the package status](README.md) for availability.

| Decision | Rule and reason |
| --- | --- |
| Publish udibo/oauth2 under Udibo\OAuth2 with PSR-4 autoloading. Use udibo/http-error under Udibo\HttpError. Keep udibo/oauth2-laravel and udibo/oauth2-symfony separate. | Rules 17 and 22. An application can use the core without framework dependencies. Each package gets a read-only split mirror because Composer reads a repository's root. |
| Support 64-bit PHP ^8.3 and test 8.3 through 8.6. Revisit the floor at the end of 2027 when PHP 8.3 leaves security support. | Rule 15. A native integer must represent every safe I-JSON integer exactly. |
| Require openssl, sodium and mbstring. Require PDO and a corresponding driver only for SQL stores. | Rules 6, 15 and 23. Check algorithm support at construction, including linked OpenSSL support for ML-DSA. An unsupported algorithm cannot select a fallback. |
| Use ClientInterface and TokenStoreInterface. Import Psr\Http\Client\ClientInterface as HttpClientInterface in examples. | Rules 1-4. PSR and Symfony use the Interface suffix. The HTTP transport and the OAuth client model remain distinct at call sites. |
| Name model types with PHPStan @template parameters and bind them once on the service or implementation. | Rules 5 and 6. Static analysis preserves application types across stores and callbacks. Constructors still check store requirements at runtime. |
| Accept named constructor arguments and return synchronously. | Rules 16 and 18. PHP applications can call the library directly without adopting an event loop. |
| Use PSR-7 requests and responses, PSR-15 handlers and middleware, PSR-17 factories and PSR-18 clients. | Rule 17. Applications supply compatible implementations. Read raw query and form bytes to preserve repeated fields, dots, and the string "0". |
| Use a readonly Scope with ordered unique strings and exact comparisons. | Rule 10. Preserve first occurrence and distinguish the empty scope from absence. Avoid numeric array key conversion by using prefixed lookup keys. |
| Parse known values to string-backed enums. Pair each extensible enum with a readonly extension value that refuses known spellings. | Rule 11. PHP enum cases cannot carry arbitrary data. The extension constructor must prevent a second representation of a known value. Only registered error codes can be emitted. |
| Use a named Absent enum case alongside null and the field's value type for fields in spec/presence.yaml. | Rule 12. Object-mode JSON decoding and property_exists distinguish omission from explicit null. Other optional fields use null for absence. |
| Inject PSR-20 ClockInterface for wall time and a monotonic source for elapsed time. Use DateTimeImmutable for instants and state the unit on numeric durations. | Rule 13. Store operations take the supplied instant so independent workers agree on expiry. |
| Wrap credentials in Secret and use #[\SensitiveParameter] on secret-bearing arguments. Require explicit expose() and compare with hash_equals(). | Rule 14. Refuse empty credentials and the redaction marker before lookup. Keep persisted Stored forms separate and test debug, logging, serialization, reflection and database paths. |
| Derive OAuth2Error from HttpError. A single client factory marks errors upstream. Inspect only the caught Throwable at the handler. | Rules 7-9. Filter local headers by spec/errors.yaml. Map upstream and unexpected errors to a private server_error. An untrusted previous exception cannot change the response. |
| Inject PSR-3 loggers, optional PSR-16 discovery and JWKS caches, clocks, randomness and transport. Keep mutable state on explicitly owned instances. | Rules 24 and 25. PHP-FPM creates independent request state. FrankenPHP, RoadRunner and Swoole can reuse a worker without sharing request data. |
| Run PHPUnit store contracts against memory and independent PDO handles with process races. Run both React HTTP and php -S with persisted SQLite state in development. | Rules 20 and 27. Independent workers must enforce the same one-use and rotation invariants as long-lived applications. |
| Release 0.x from main through owner-gated php/vX.Y.Z tags and plain mirror tags. | Rules 21 and 22. Packagist follows the mirror and root tags remain available to other packages. |

## Divergences

No behavior has been certified. Rule 26 requires an issue and ledger entry for
each observable gap. Unsupported algorithm cases must record the capabilities
of the runtime used in CI. A milestone closes only after its checks run.

## Implementation notes

- Rule 14. Secret captures a SensitiveParameterValue inside a fresh closure.
  PHP object equality then cannot compare the stored strings. Generic encoders
  see the redacted value. Only matches() compares presented bytes.
- Rule 15. The IDNA check uses symfony/polyfill-intl-idn for UTS 46 when
  ext-intl is absent. PHP's URL parser alone accepts malformed ACE labels.
  The standard filter extension validates IPv6 literals. PSR dependencies
  enter the runtime manifest with the components that first consume them.
- Rules 17 and 24. React HTTP and Nyholm PSR-7 are development dependencies.
  The SQLite harness uses a temporary database and a new handler per request.
  The PHP built-in server receives only the database location from its parent.
- Rule 26. Open work is tracked by the [scenario ledger](../conformance/expected-failures/php.json),
  [store inventory](../conformance/contracts/untested/php.yaml) and [vector inventory](VECTORS.md).
  The logout scenarios exercise registered redirects and check that an
  unregistered logout URL never receives a redirect.
- Rules 14 and 23. Signing keys use OpenSSL handles. Import validates RSA
  private integer relationships with brick/math because OpenSSL can silently
  fall back to a full exponentiation when CRT parameters are inconsistent.
  Arbitrary precision arithmetic is confined to key import. PSS verification
  checks RFC 8017 encoding and an exact digest-length salt after OpenSSL's
  public operation. Issuance supports ES256, RS256 and RFC 9964 ML-DSA.
- Rules 13 and 23. TOTP verification reads the clock once and returns the
  newest matching step. The caller must commit the step or consume a matched
  recovery code atomically. A match alone cannot authorize a session.
- Rule 26, [#670](https://github.com/udibo/oauth2/issues/670). ML-DSA keys
  require PHP 8.4 and OpenSSL 3.5 or newer for digest-free signing. Older
  runtimes reject them at construction. Argon2id uses sodium. Legacy Argon2i support depends on the PHP
  password provider. Argon2d and PHC scrypt imports require the explicit migration adapters below.
- Rules 13 and 20. The replay store takes DateTimeImmutable wall-clock
  expiries. Rate windows are elapsed milliseconds on a monotonic timeline.
  Every worker must use the same origin for counter reads and pruning.
  Wall-clock cleanup cannot expire a live rate window.
- Rule 20. Reusable PHPUnit traits live under Testing\Contract. Fibers
  exercise synchronous single-worker stores. Each database contender opens
  its own connection in a child process before waiting for the parent's
  start signal. Schema installation is explicit. The MySQL adapter verifies
  InnoDB because a nontransactional table cannot enforce exclusive claims.
- Rules 5, 6 and 10. ClientInterface exposes one immutable registration so an
  application can use ClientRegistration directly or provide its own client.
  Snapshot PHP array elements individually to sever references to the caller.
  Policies return ScopeDecision::Accept, ScopeDecision::Reject or a concrete
  Scope. A concrete empty scope remains distinct from accepting an absent one.
- Rules 14 and 24. OpaqueTokenGenerator takes an instance of CryptoSafeEngine.
  Application code can replace TokenGeneratorInterface without making a
  predictable random engine a valid production setting.
- Rules 5 and 14. The client and user services accept application-defined
  model types. Reference PDO adapters use ClientRegistration and User, with
  distinct client modes and one unique subject key across both directories.
  Paired memory services reserve client subjects in the user directory.
  Custom user directories must keep their subjects disjoint from client IDs.
  Store high-entropy client secrets as SHA-256 digests and user passwords
  as Argon2id hashes. A public client has no issued credential.
- Rules 5, 13, 14 and 20. RefreshToken composes a Token so access-only
  callers never receive a refresh credential. A refresh lookup cannot
  reconstruct the original access secret from its digest. Its empty Secret
  cannot authenticate. Both stores persist StoredToken snapshots with
  SHA-256 credential digests, then resolve current principals on reads.
  Replay grace accepts fractional seconds and compares milliseconds.
- Rule 26. Install schema/tokens.sql once. Give each PDO token store a
  dedicated exception-mode connection. The family lock, parent claim and
  successor insert share a transaction. SQLite serializes writers. Other
  engines can abort a transaction on conflicting lock orders, so the
  adapter retries serialization conflicts up to three times. A spent
  parent retains its family for later code replay, including when the
  successor introduced the family. Use DurableTokenStoreContract with
  independent handles and an insert fault fixture for persistent stores.
- Rules 12 and 14. AuthRequestRecord uses Absent::Value, null and an integer
  for the three max_age states. Only explicit false for scopeForwarded lifts
  the callback scope check. StoredAuthRequestRecord wraps its JSON document
  in Secret because the document contains the PKCE verifier and can carry
  a session credential.
- Rules 13, 20 and 24. Use a private pending request store for each client
  and browser session. For PDO, install schema/auth-requests.sql and pass
  a stable private owner ID and a separate 32-byte key. XChaCha20-Poly1305
  binds the encrypted document to the owner and state digests. One lock
  per owner serializes claims and insertion order across workers. The
  default cap is 1000. Null disables the selected cap or pruning interval.
  Pruning runs on writes. The callback still checks age against its clock.
- Rules 5, 8, 13 and 14. Call authorizationCodes() on the reference token
  store to create its paired code service. The PHP adapters share a single
  transaction boundary so a failed token insert leaves the code usable.
  The default lifetime is 600 seconds. The caller validates expiry.
  PDO installations also need schema/codes.sql.
- PHP uses the closed return union Exchanged, Claimed or Refused. The
  reference stores only issue or report an unavailable code. A custom
  adapter can return Refused with its OAuth2Error or throw. The grant
  classifies the outer error as specified by spec/exchange.yaml.
  Exchange uses the presented code digest for the claim and replay index.
  The contract kit exercises grant-level replay and held claims.
- Rules 12, 13 and 14. The paired devices() service uses the defaults in
  spec/defaults.yaml. Install schema/devices.sql for PDO. The two factories
  on DeviceAuthorizationKey accept strings and immediately wrap the code.
  A lookup only recovers the code presented by the caller. The other Secret
  is empty. Approval with a null scope keeps the requested scope, matching
  the shared optional-field rule. Pass an empty Scope to grant no scopes.
  Decisions check expiry under the row lock, including on a database retry.
  A committed decision stays final if a principal disappears during the
  subsequent read. The grant checks approval and expiry before exchange.
- Rule 24. The injected cryptographic engine generates both credentials.
  User codes sample the reference alphabet uniformly in two groups of four.
  The device credential is a UUIDv4. Store only SHA-256 digests of both.
- Rules 13 and 20. Account locks expose DateTimeImmutable deadlines and
  integer millisecond durations. The reference clock saturates an unbounded
  duration at PHP_INT_MAX milliseconds. Install schema/lockout.sql for PDO.
  A dedicated connection reserves each attempt under a row lock. Release
  an attempt when its credential was never checked, and reset on success.
  The bounded memory store keeps active locks beyond the idle lifetime.
- Rule 26. The identity runner covers password sign-in, lockout, mail, migration,
  rate limiting, MFA, passkeys and external sources under PHPUnit and both
  live harness modes. The SQLite harness snapshots
  only the test fixture inside its private database. It never accepts a
  serialized fixture from the request body.
- Rules 14 and 20. The OTP store supports overlapping deliveries. It orders
  records by creation time and then insertion order. A successful claim
  retires active codes for the pair through that creation time. Use
  schema/otp.sql for the PDO store. Code hashes are wrapped in Secret
  because the input space of a numeric code is small. A record ID must
  be unique. Both stores reject accidental reuse and keep inactive records
  for overlapping attempt counters. Applications should remove old records
  after no verification request can still refer to them.
- Rules 14 and 20. The MFA store wraps seeds in Secret. Recovery digests
  use the string form returned by RecoveryCode::hash, with sensitive
  parameters and redaction inside the store. Use schema/mfa.sql with a
  dedicated connection and a separate 32-byte key shared across workers.
  XChaCha20-Poly1305 binds the encrypted state to its user. Each write
  takes the user's lock before reading the current state, including on
  first enrollment. MySQL writes exceeding the TEXT limit fail before
  an update so permissive SQL modes cannot truncate the ciphertext.
- Rules 13 and 20. Passkey stores retain binary COSE keys, immutable
  timestamps and browser hints. Lists use oldest creation time first,
  with insertion order for ties, following the shared contract and Python.
  Install schema/passkeys.sql for PDO. A per-owner lock enforces the cap
  and a global primary key covers credentials across relying parties.
  A revision makes updates observable even when a synced credential
  reports zero twice at the same instant. The caller verifies assertions
  and counter policy before the store compares the previous count.
  The PDO adapter retries the entire rolled-back registration up to three
  times on serialization conflicts, deadlocks and MariaDB error 1020.
- Rules 13, 14 and 20. Applications implement RevocableSessionServiceInterface
  and optionally ListableSessionServiceInterface. Use instanceof for listing
  support. SessionSummary contains a non-secret record ID and UTF-8 display
  fields. Omit undecodable browser hints. The reference registries store a
  fixed activity snapshot and fixed absolute and idle deadlines at registration.
  Install schema/identity-sessions.sql for PDO. Never reuse a record ID.
  Authenticate each request separately and consult isLive with the authenticated
  owner and record ID before accepting the session. Implement the interfaces
  on your own authority for rolling session lifetimes.
- Rules 8, 13, 14 and 20. IdentityUserStoreInterface is generic over an
  application's IdentityUserInterface. Reference registration accepts
  login (falling back to username and then identifier) and email. Blank
  keys are refused. Keys match exactly, including case, after the calling
  service's normalization. Both fields share a unique namespace to prevent
  ambiguous sign-in. Extra profile fields are ignored. An email change
  resets verification. The store binds a mailed link to the exact address.
- PasswordCredential retains digest, salt and optional PasswordHashParams.
  An imported hash is a Secret. Pass it as the legacyCredential argument
  to replaceCredential when migrating. Credential checks compare bytes
  with hash_equals. The nullable native expectation distinguishes a first
  upgrade from rehashing a native password. Reads must use the primary.
- Install schema/identity-users.sql and schema/identity-sessions.sql in
  the same database. Supply one dedicated 32-byte identity encryption key
  across workers. XChaCha20-Poly1305 binds each password record to its
  account and column. A reset replaces the native password, drops the
  foreign hash and revokes all live sessions in one transaction. The
  memory adapter stages credential changes privately until revocation
  succeeds. Use the same session registry to check every signed-in request.
- IdentityError uses an IdentityErrorCode enum because PHP reserves the
  exception code for an integer. Its integer code is the HTTP status.
  Inspect the enum at the handler and expose only its wire value. Only
  rate_limited carries a retryAfterMs value and it must be positive.
- Rules 13 and 18. DiscoveryCacheInterface accepts a synchronous loader
  returning validated public metadata. DiscoveryCacheEntry snapshots a
  JSON object and returns a detached copy. A null deadline represents an
  unbounded lifetime. The default memory cache holds 100 issuers for one
  hour. PSR-16 stores the exact deadline alongside the document because
  backends round lifetimes to seconds. Use separate namespaces for
  different trust boundaries and never mix test and live transports.
- The memory and PSR-16 caches allow independent concurrent loads. To
  collapse overlapping loads within a fiber worker, install
  revolt/event-loop and pass that worker's driver to CoalescingDiscoveryCache.
  The explicit driver lets the scheduler wake each waiting fiber without a
  global loop. An interrupted wait leaves the owner and other waiters alone.
  Use IndependentDiscoveryCacheContract or CoalescingDiscoveryCacheContract
  to test the appropriate mode. Both include DiscoveryCacheContract.
- Rules 13, 14 and 20. TokenFlowRecord accepts a token digest and snapshots
  the complete optional data object. A lookup includes expired and spent
  links. The service checks purpose and expiry before a conditional claim.
  Use a fresh digest for each issued link. Saving the same hash replaces
  the whole record, as in the TypeScript store.
- Install schema/token-flows.sql for PDO. The shared 32-byte key seals
  each record including its subject, purpose, digest, expiry and binding.
  A pair lock serializes invalidation and replacement. Set a retention
  window long enough to report expired and consumed links. After that
  window prune udibo_flow_tokens by expires_ms using an application-clock
  cutoff. That column is a cleanup hint. Enforcement uses the sealed expiry.
  During offline maintenance remove udibo_flow_pairs rows with no remaining
  records. Keep those locks in place while writers are active.

## Direct client

- Rules 13, 14 and 24. Pass a PSR-18 transport and PSR-17 factories to
  ClientHttp. Configure the transport to refuse redirects and bound DNS,
  connect, read and total request time. PSR-18 cannot interrupt a blocked
  call. The client also checks elapsed monotonic time after sending and
  while reading bounded JSON. With private networking disabled, a transport
  must implement NetworkGuardInterface and pin the actual dial address.
- Rules 8 and 15. DirectClient accepts a PSR-20 clock, an atomic pending
  request store scoped to the initiating session and an optional discovery
  cache. A separate trusted PSR-16 cache may retain verified public signing
  keys for up to one hour. Isolate both caches by transport policy. ID tokens
  use the issuer's RS256 or ES256 keys and the shared 120-second tolerance.
  Device polling accepts an absolute deadline and a cancellable wait callback.
- Rule 14. Pass TokenBundle explicitly and persist the replacement returned
  by refresh or ProtectedResponse. If resource I/O fails after rotation,
  RefreshedRequestException carries the replacement. Keep the DPoP key with
  the credentials. Automatic retries require a seekable request body.
  Client instances contain no process-wide session or token singleton.
- In the conformance suite, a separate peer process serves cross pairings
  so a synchronous client never waits on its own blocked event loop.

## Resource server

- Rules 5 and 16. A ResourceServer accepts a typed token reader or a
  request resolver returning ResourceContext. A fixed origin and a resolver
  cannot be supplied together. Use the application callbacks on TokenProjection
  when the issuer maps its subjects differently from the standard projection,
  which treats a subject equal to the client identifier as a machine.
- Rules 7, 8 and 25. PSR-15 middleware attaches AuthenticatedContext under its
  class name. It catches authentication failures only. The default response
  uses OAuth JSON. Select problemDetails for RFC 9457. The PSR-3 logger gets
  the exception class without request data or traces. DPoP challenge failures
  at the resource use 401. The token endpoint retains the registered 400.
- Rules 13, 14 and 24. Configure a five-second transport timeout for key
  retrieval. Readers keep public keys per instance. The refresh interval
  limits unknown-key requests, and failed fetches never reset the stale
  deadline. An optional trusted PSR-16 jwksCache applies both limits across
  requests, because PHP-FPM discards the instance after each one. PSR-16 has
  no atomic add, so a refresh is claimed by writing its attempt time first,
  in an entry apart from the keys so that a claim cannot restore older keys.
  Workers reading in that instant can also fetch. Until any fetch has
  answered, each worker makes its own so that a cold start refuses nobody.
  First fetches that fail together count as one failure for the retry wait.
  Age counts from the start of a fetch. An older answer is checked against the
  stored one and dropped, though one written between that check and the write
  can still be replaced. Token bodies need a seekable PSR stream for form authentication
  so downstream code sees the original cursor. Use an Authorization header
  with streaming uploads. An invalid header never falls back to a body token.

## Cross-language reports

Run `python3 scripts/cross.py --reports /tmp/php-worker` from php/ and
repeat with `--sqlite --reports /tmp/php-sqlite` after installing the
TypeScript and runner dependencies. Both directions use the server
language's expected-failures ledger. This keeps PHP server issues from
masking regressions in the PHP client against the TypeScript server.
Each mode produces a JUnit file named for each server.

## Authorization server

| Decision | Reason |
| --- | --- |
| Use named grant arguments on ServerServices and check their store capabilities at construction (rule 6). | A configured code or device grant must share an atomic commit with token storage. Password authentication requires an explicit legacy service. |
| Accept either fixed services or a request resolver (rule 16). | PSR-15 handlers share immutable configuration while each request resolves its own transaction and application models once. Use endpoint values as keys in the endpoints map. The dispatcher, discovery and proof checks use the same URLs. |
| Return AuthenticationOutcome to indicate active authentication for the current request. | A restored session can supply AuthenticationContext but cannot satisfy a forced sign-in. The application controls interaction and consent. |
| Prepare claims and signing before spending a credential (rule 8). | Equivalent hydrated records reuse the prepared response. A changed identity, scope, actor or authentication event requires fresh claims. Read only the outer exception and isolate notification failures from the result. |
| Snapshot the may_act constraint as JSON in token storage. | Preserve absent, null and object values across memory and PDO handles without persisting an arbitrary claims object or an access credential (rule 14). |
| Use PSR-17 for every response. | Applications can use any PSR-7 message implementation. The development SQLite router sets the status after headers because PHP changes it on WWW-Authenticate. |

Run the server example with PHP assertions enabled. It uses in-memory adapters
and a manual clock. Use a real PSR-20 clock and persistent stores in production.
The shared exchange matrix drives store outcome tests for both code grants.

### Sign-in requirements and discovery

Sign-in and consent callbacks receive a PSR-7 request with an
`AuthenticationRequest::class` attribute. Reading the verified prompt, age
and context preferences from the attribute avoids reparsing the form and
keeps the original request immutable. The same prompt list controls discovery
and validation. The metadata test evaluates the full condition matrix in
`spec/metadata.yaml`, with S256 available whenever the code grant is enabled.

### Direct-client sessions and logout

- Applications persist TokenBundle explicitly. DirectClient reports the
  SessionEvent enum, replacement bundle and optional error code through a
  constructor callback. An invalid refresh grant reports Error. Clear the
  application's obsolete bundle on that failure. LoggedOut is emitted only
  after local sign-out succeeded. The callback cannot change an exchange
  result, and its exceptions never reach the logger (rule 8).
- Pass the application clear operation to logout. It runs even if pending
  request cleanup fails. A refresh-token revocation is attempted in either
  case. The URL returned by endSession is secret because it may include
  id_token_hint (rule 14). Enable includeClientId for BFF redirects.
- Bind back-channel sign-out to the verified provider subject and the
  original provider session identifier. A local user alias has no role in
  that match. The standalone verifier can validate without consuming.
  Receivers pass a shared ReplayStoreInterface, such as PdoWindowStore.
  They must wait for the atomic claim before ending a session. Claims include
  issuer and client in their digest and live through expiry plus clock skew.

## Password sign-in

| PHP decision | Reason |
| --- | --- |
| Map PasswordIdentityService to Pbkdf2PasswordHasher and PasswordHasherInterface. | The class derives and verifies passwords. IdentityService owns account creation and authentication. Rule 14 keeps the original input and digest in Secret wrappers. |
| Count UTF-16 units before applying a list of validator closures. | This matches the shared password lengths for combining marks and supplementary characters. Validator outages become weak_password unless a typed IdentityError specifies the outcome (rule 8). |
| Use Unix milliseconds for fixed windows by default and real elapsed time for the failed sign-in floor. | Workers and hosts sharing counters need one clock origin; a per-host monotonic clock disagrees between hosts. Inject a monotonic source only when every counter user shares it. The real sleeper rechecks elapsed time after an interruption (rule 20). |
| Inject a CryptoSafeEngine per hasher and use backed enums for event types, failure reasons and ProtectionMode. | Rule 24 allows independent test fixtures. Typed events let an application distinguish a refusal from a logged decision without inspecting exception text. |

## Identity mail

| PHP decision | Reason |
| --- | --- |
| TokenFlowService accepts TokenPurpose or an application string. Inspection returns ResolvedToken or TokenRefusal. | A typed refusal lets a page distinguish expiry without allowing that page to spend a credential. The atomic store claim decides the winner across processes. |
| A delivery closure accepts a DeliveryMessage containing the stored address, the purpose and a Secret token. A configured baseUrl supplies a Secret URL (rule 14). | A queue adapter can select the template by purpose. Callers must get the base URL from application configuration and the mailbox from the account record. |
| A reset writes the credential and revokes local sessions atomically. Optional external session revocation follows that commit. | After a failed external revocation the application must retry that operation separately. Reusing a spent reset token is unsafe. Events report the failed step without exception text (rule 8). |
| Require a mailLimiter whenever a mail flow is configured, and a rateLimiter for MfaService. IdentityRateLimiters can override individual flows. | Other ports default to a process-local budget. Under PHP-FPM that budget starts empty on every request, so a default would silently allow unlimited TOTP guesses and mail. Callers pass a limiter over a shared store; MemoryRateLimitStore suits one long-lived worker or tests. |
| The BFF requires a shared PSR-16 jwksCache when back-channel logout uses the built-in verifier. Without one, ID and logout token key sets are reused only within one process. | Other ports keep the issuer key set in process memory for an hour and refetch early at most every 30 seconds. Under PHP-FPM that memory is empty on every request, so each unauthenticated logout POST would fetch the issuer key set. A custom verifyLogout owns its own caching. |

## Passwordless sign-in

| PHP decision | Reason |
| --- | --- |
| Bind the link with SignInLinkBinding. Store the Secret nonce in the browser and send only its digest with the link. | An absent or mismatched proof leaves a bound link unspent. Returning SignInLinkRefusal preserves the distinction from an expired or unknown link. |
| IdentityOtpOptions supplies a store, clock and optional settings. EmailOtpService accepts its own limiter for standalone use. | IdentityService charges one shared budget for code requests and verification. Injecting a separately throttled service would double-count requests. The otpStore argument remains available for reset-only applications. |
| Use a Secret for digits, even for numeric-looking codes, and sample the clock after retiring the previous delivery. | Rule 14 protects the digits in diagnostics. Keeping a string preserves leading zeros. The full lifetime starts at issuance. |

## Imported passwords

| PHP decision | Reason |
| --- | --- |
| Use an ordered list of LegacyPasswordVerifierInterface implementations. Pbkdf2Verifier reads Django, Passlib and PHC records. | Selection is explicit. A failed verification never falls through to another algorithm. Salt and output lengths and the total number of digest blocks bound native work. |
| Use Secret for both the entered password and the stored encoding (rule 14). | Neither belongs in a trace. A verifier that could not run throws PasswordNotCheckedException, allowing the service to release the reserved attempt. |
| Replace a legacy credential by comparing both the absent native field and the exact imported encoding. | A concurrent reset wins. On a lost comparison the service verifies the new credential, and a later login always prefers the native credential. |

## Multi-factor authentication

| PHP decision | Reason |
| --- | --- |
| Totp::generate returns GeneratedTotpSecret with raw and Base32 Secret fields (rule 14). | Use the raw key for calculations and the encoded form for authenticator setup. Never log the provisioning URI. |
| MfaService::verify returns MfaVerified or MfaVerifyFailureReason. | Only an explicit instanceof MfaVerified check permits sign-in. A replay carries its own audit reason. Enrollment confirmation and verification use the same budget. |
| Use a shared limiter and MfaStoreInterface when workers change. | A fresh process must observe both the attempts spent and the latest accepted TOTP time step. The service records a claim before returning success. |

## Identity HTTP integration

| PHP decision | Reason |
| --- | --- |
| IdentityRoutes implements PSR-15 middleware and accepts PSR-17 factories. | Applications own session creation and the next handler. Read seekable bodies from the start and preserve raw form keys and repeated values. |
| Supply CAPTCHA proofs and passwords as Secret (rule 14). | The validator sends only a five-character SHA-1 prefix. Provider failures use sanitized diagnostics. |
| CaptchaOutcome::verify and BreachedPasswordValidator default to failOpen true during provider outages. | This matches TypeScript. Set failOpen to false on each to refuse requests during outages. Missing CAPTCHA proof always fails with a configured provider. |

## Passkeys

| PHP decision | Reason |
| --- | --- |
| Keep the ceremony ID as Secret in the initiating session and send only the typed options to the browser (rules 14 and 24). | An injected CryptoSafeEngine supplies fresh random bytes. Each completion takes the challenge exactly once. |
| Decode browser responses as stdClass and retain integer and text CBOR labels separately. | PHP arrays conflate integer and numeric string keys. The reader bounds nesting and collection sizes and retains the original COSE bytes. |
| Follow the Rust expectation for Firefox 117 in passkey-authenticator-data.json (rule 26, [#680](https://github.com/udibo/oauth2/issues/680)). | Refuse trailing bytes after the declared map. TypeScript repairs this historical encoding. |
| PasskeyService accepts an optional assertion limiter. | As in TypeScript, configure it explicitly and provide a rateLimitKey for discoverable sign-in. Apply a start limit at the HTTP boundary before allocating challenges. |
| Use sodium for Ed25519 and OpenSSL for ES256, RS256 and optional ML-DSA. | Refuse unsupported ML-DSA configurations at construction under the same runtime limits as JOSE. Attestation is never requested or trusted. |

## Native password migration

| PHP decision | Reason |
| --- | --- |
| BcryptVerifier uses password_verify. Argon2Verifier and ScryptVerifier are optional, explicitly constructed Linux adapters (rule 4). | PHP exposes neither Argon2d nor arbitrary PHC scrypt through its standard password API. These adapters call the system libraries via ext-ffi. No shell commands or caller-selected library paths are involved. |
| The PHP runtime must permit FFI::cdef and load libargon2.so.1 for Argon2 or libcrypto.so.3 for scrypt. | Construction throws with the missing dependency when unavailable. FFI is normally restricted outside CLI. Keep it restricted on general-purpose web workers. An application can supply its own LegacyPasswordVerifierInterface implementation instead. |
| The native adapters have no concurrency limit (rules 20 and 24). | Each check is a blocking call that one PHP worker finishes before it starts another, so a limit inside the worker could never be reached. Size the worker pool for the memory concurrent checks use. |
| PHP permits lowering the limits within a 256 MiB ceiling, ten Argon2 iterations, sixteen Argon2 lanes and four scrypt lanes (rule 26, [#681](https://github.com/udibo/oauth2/issues/681)). | Avoid integer overflow and unbounded work on stored configuration. Python allows some higher ceilings. Argon2 uses KiB and scrypt uses bytes. |

## External sign-in

| PHP decision | Reason |
| --- | --- |
| ExternalAuthFlow accepts a raw callback URL, query or form body and a separate transient. | The application knows how to bind the initiating session and consume its transient. Preserve duplicate values so no callback selects an ambiguous state, issuer, code or error. |
| StoredExternalAuthTransient wraps the JSON in Secret. The creation time uses ISO 8601 with microseconds. | Rules 14 and 24. Keep the verifier, nonce and state out of diagnostics and preserve the lifetime across workers. Require a positive lifetime. |
| Keep a list of provider permissions and a configurable separator (rule 10). | External providers can require comma-separated permissions. The application can replace provider defaults and a single start can override them again. |
| Pass the token result as Secret-wrapped JSON and the profile as stdClass. | Do not copy token responses to profile raw data. Generic UserInfo must be a JSON object. If there is no profile endpoint the mapping callback receives the sensitive token object directly. |
| ExternalAuthError has an enum code, an upstream flag and an operator message (rules 8 and 26). | PHP uses fixed diagnostics for upstream errors and omits provider error text. The handler must show a local outcome. No upstream cause crosses the response boundary. |

## GitHub and Discord

| PHP decision | Reason |
| --- | --- |
| GithubProvider implements ExternalProviderInterface. DiscordProvider::create returns a configured OAuth2Provider. | GitHub uses a separate email endpoint and its own authorization parameters. Discord uses the generic connector with a fixed mapping. |
| Require nonempty client credentials at construction for these confidential providers (rule 14). | A missing secret is a configuration fault. GitHub uses PKCE on every ExternalAuthFlow start and checks its presence on completion. The lower-level GitHub methods also accept direct inputs without PKCE, as in TypeScript. |

## External OpenID Connect

| PHP decision | Reason |
| --- | --- |
| OidcProvider uses ClientHttp discovery and the direct client's response shape checks. | Both well-known documents are tried under the issuer path. Validate the issuer before caching, and check the endpoints again on cache reads. An external OIDC response may omit token_type as in TypeScript. When present it must be Bearer. |
| Require both PKCE and nonce on direct OIDC provider calls as well as through ExternalAuthFlow (rule 26, [#681](https://github.com/udibo/oauth2/issues/681)). | PHP refuses incomplete low-level inputs before the first network call. Use ExternalAuthFlow to generate and retain both values. |
| Inject DiscoveryCacheInterface and a separate optional PSR-16 JWKS cache (rules 20 and 24). | Key rotation and failed-fetch cooldown use the same clock across callbacks. Scope caches to the transport trust boundary. |
| GoogleProvider::create configures OidcProvider. Keep AzpPolicy::Conditional by default. | The explicit Ignore policy supports cross-client Google accounts. In either mode the audience must contain the configured client. |
| AppleClientSecretFactory accepts PKCS#8 PEM or its base64 body as a Secret. An injected callable can sign externally (rule 14). | The factory caches per instance, renews before expiry, and signs again after clock rollback. Workers can use a key service without loading private keys locally. |
| AppleProvider requires a nonce even on direct calls (rule 26, [#681](https://github.com/udibo/oauth2/issues/681)). | ExternalAuthFlow supplies it automatically. The ID token supplies verified identity claims. Capture any first-grant display name separately from Apple's form post as user input. |
| BFF cookie lookup keys are sensitive strings, while newly issued cookie values are Secret (rule 14). StoredSessionData preserves object claims. | The PDO adapter authenticates each payload against the cookie index. The namespace separates relying parties and issuers. Both stores enforce creation time and absolute age at millisecond precision. The public lifetime uses seconds to match Max-Age. |
| RefreshLockStoreInterface passes a short-lived RefreshLeaseInterface into a synchronous callback (rules 13, 20 and 24). | Re-read inside the lock. SessionUnavailable means the browser must sign in again. A PDO worker claims a timed lease in one statement and fences each lease write by identifier and expiry. Configure synchronized clocks and shorter network deadlines than the lease. A memory store can use an injected Revolt driver to wake waiting Fibers. |

## Browser applications

| Decision | Reason |
| --- | --- |
| Bff is a PSR-15 handler with PSR-17 factories and a configured public origin (rules 8, 20 and 24). | Redirects and provenance checks must remain independent of Host. Fixed callback outcomes prevent upstream descriptions and URIs from reaching the browser. Supply a PSR-3 logger for sanitized operational warnings. |
| Use EncryptedCookieAuthRequestStorage for both the browser binding and optional stateless storage. | With a server adapter only state hashes and timestamps ride in the cookie. Use PdoAuthRequestStorage to consume requests atomically across workers. Without it, retain up to three pending requests and rely on the issuer to consume each code once. |
| Cookie encryption uses AES-256-GCM and HKDF-SHA256 with a separate purpose and application context. Pass keys newest first (rule 14). | Previous keys open existing cookies while every write uses the first key. A stateless session cannot revoke a retained copy or coordinate concurrent refreshes. Use PdoSessionStore for those guarantees and for back-channel logout. |
| Enabling back-channel logout requires shared replay protection. The built-in verifier uses issuer metadata. Applications can supply a verifier returning VerifiedLogout. | The receiver spends the signed token identifier before removing sessions, and matches the provider subject independently of any local display profile. |
| The BFF preserves an updated cookie even after a subsequent PSR-18 transport failure. | Once the issuer rotates a refresh credential, discarding a replacement cookie would silently sign out the user. |

## Key management

| Decision | Reason |
| --- | --- |
| SigningKey::generate uses OpenSSL for EC and RSA key generation. An injected CryptoSafeEngine supplies UUIDv4 identifiers and ML-DSA seeds (rules 14 and 24). | Each generated key can go straight into SigningKeys. The private JWK leaves SigningKey only through export as a Secret. The public JWK is a separate copy. |
| The Composer binary uses explicit command options and PSR-20 time for rotation. | The command writes a synchronized file with mode 0600 in the target directory before atomically renaming it. It refuses symlinks and non-regular outputs. Store keys in a directory private to the operator. |

## Local identity provider

| Decision | Reason |
| --- | --- |
| Keep React HTTP and Nyholm PSR-7 optional for applications. Install both in the development project for the CLI. | The CLI supplies PSR-17 factories to the same synchronous PSR-15 handler. The core has no dependency on a concrete HTTP implementation. |
| Only display the bound URL and issuer (rules 14 and 26). Provide IDP_ADMIN_TOKEN explicitly to use admin routes. | A generated admin token stays private even when a CI system captures stdout. |
| Store browser interactions in one worker with single-use form tokens and HttpOnly cookies. | Returning to the original authorization request never requires trusting a redirect supplied on form submission. |

## Application fixtures

| Decision | Reason |
| --- | --- |
| MemoryAuthorizationServer takes a combined PSR-17 factory, a PSR-20 clock, typed seed tuples and named grant switches. | A fixture uses the application types through PHPStan templates. Each test controls its clock and credentials. |
| InProcessIssuer implements PSR-18 and dispatches to exact PSR-15 endpoint URLs. | DirectClient works unchanged. A browser authorization request requires an explicit call to authorize, where a test chooses its user, sign-in outcome and consent. |
| BffSessionFixture tracks the current cookie as a Secret (rule 14). | Expiring an access token in a sealed session may replace the cookie. Tests can read the new value without sending it to a logger. |

## Store policies in the test kit

| Decision | Reason |
| --- | --- |
| Publish separate PHPUnit traits for scoped clearing and single-code replacement (rule 20). | Each policy has its own cases and fixture. Applications select the trait that matches their store. The PHP memory and PDO defaults retain overlapping deliveries and clear all pending sign-ins for a private client. |
| Suspend two PHP Fibers at the OTP create boundary. | Both sends have invalidated previous codes before either insert. This reproduces overlapping sends without sleeping or changing production code. |
| Use a PHPUnit scheduling hook for grant concurrency (rule 20). | Fibers coordinate HTTP requests and a second PHP process contends for the same database row. Independent transactions distinguish a lost claim from an issuer-wide lock. Record both workers' generated credentials so that losing candidates can be checked against the store. |
| Combine the durable request cases with one clearing policy (rule 20). | Independent connections do not determine whether clear removes all requests or just expired ones. |
| Use issuer-relative metadata in the in-process server and normalize both sides of the authorization endpoint comparison with PSR-17 (rules 17 and 24). | The fixture exercises DirectClient discovery under a path and accepts equivalent host case and default port representations. Explicit endpoint overrides still take precedence. |
| Inject CryptoSafeEngine for generated BFF fixture credentials (rule 24). | Each test can supply its own source and production defaults use the system generator. |
| Accept one permission or a list on PermissionClient and copy each list entry. | PHP references can otherwise change the requested names during a transport callback. The result exposes a fresh stdClass from results() to preserve numeric names and prevent mutation. |
| Map permission-check failures to upstream exceptions (rules 8 and 14). | The HTTP status determines the error even when closing a rejected response fails. A stalled body is temporary, while an oversized or malformed answer cannot authorize access. |
| Use a PSR-18 client and PSR-15 handler on one FakeTenant fixture (rules 13 and 17). | Inject a PSR-17 factory and clock. Ordinary PHP named arguments replace seed option bags. addApplication supplies the default code and refresh grants. addClient respects an explicit ClientRegistration, including no grants. |
| Run the reference tenant contract inside the PHPUnit coverage process (rules 20 and 27). | A private Unix socket carries fixture operations and PSR messages between the unchanged Vitest cases and PHP. A missing case, skip or failed process fails PHP CI. No browser or network listener is needed. |
| Publish TenantContract as 92 independent PHPUnit methods (rule 20). | A fixture interface provides the application credentials, ClientHttp and named seeding operations. Each test creates its own fixture and releases it through PHPUnit After. Credential fields use Secret and TokenBundle (rule 14). |
| Separate optional permission deregistration into PermissionDeregistrationFixtureInterface (rule 2). | Applications without permission lifecycle controls skip that case. The bundled fixture implements it and CI requires all 92 cases. |
| Keep the optional HttpFoundation conversion shared between the adapters (rule 17). | Both use Symfony messages. The application provides the PSR-17 factory and installs symfony/psr-http-message-bridge. The core has no runtime dependency on Symfony or a PSR-7 implementation. |
| Resolve Laravel PSR-15 handlers by a fixed container binding on each invocation. | Rules 17 and 22. Route metadata can be cached and a long-lived router need not retain the handler. Adapter tags use Composer self.version to pair with the tested core. |
| Bind named Symfony handlers at container compilation. Use a stateless firewall and a principal with a user or client prefix. | Rules 14 and 17. The principal distinguishes client credentials from users without copying the access token into the security token or session. |
| Restore the raw query and the Content-Type header after conversion. | The framework query bag loses dotted and repeated fields. Suppressing eager JSON parsing preserves a seekable body and lets each endpoint enforce its own size cap. |
| Keep the PSR response cache directives and SameSite spelling. | HttpFoundation normally adds private to no-store and lowercases SameSite. Cookies use the framework's name, domain and path key. A later cookie with the same key replaces an earlier one. |

## Resource authorization

- Rules 1, 8 and 17. AuthenticatedContext has a readonly Authorization
  snapshot. ResourceServer::assertAuthorized checks scope under the
  configured policy before the account and organization conditions.
  A policy must return true. Authorization::hasScope checks literal
  containment, while ResourceServer::hasScope includes the policy.
- OrganizationRequirement::any(), byId() and bySlug() model the
  discriminated organization conditions. Passing a missing selector to
  a named match must never widen access to all active organizations.
  Role and permission lists detach references, including PHP array
  elements passed by reference.

## Browser continuation and cryptographic helpers

- Rules 14 and 19. ReturnTo counts UTF-16 code units and resolves HTTP
  dot segments and path separators for the safety decision. It returns
  the original text so callback encoding and duplicate fields survive.
  The application supplies trusted fallback and login routes.
- Pkce::method resolves only explicitly configured closures. The default
  map contains S256 alone. Challenge syntax and method admission are
  separate checks. Generating state produces a UUIDv4 inside Secret.
- Rule 14. DpopProof::generateKey returns a native OpenSSLAsymmetricKey.
  PHP permits private key export. Keep the handle private and reuse it for
  bound credentials. TypeScript uses a non-extractable Web Crypto key.
- SealKey::unsealJson decodes JSON in object mode, preserving empty objects
  and numeric property names. Serialize explicit stored forms before
  sealing. A Secret in a JSON value serializes to its redaction placeholder.

## Wildcard registrations

- Rule 17. Leave wildcard matching disabled by default. Applications can
  supply a PublicSuffixList instance or a callable that returns a boolean.
  ServerServices converts it to a closure once. A positive or non-boolean
  result for the parent or its probe child rules out the registration.
- The list is an immutable, application-owned copy of the same ICANN and
  private rules as TypeScript. Regenerate the packaged JSON with
  `node scripts/public-suffix.ts --write` after refreshing the TypeScript
  snapshot. The drift gate checks all rules and their source metadata.
  The registration diagnostic reports the rule without echoing a URL.

## Client storage and clocks

- Rules 5 and 14. TokenStorageInterface stores a complete immutable
  TokenBundle for one login session. PHP keeps the rotated refresh token
  and logout binding on that bundle. Use RefreshTokenStorageInterface
  for an application that keeps the refresh credential separately.
  Unlike the TypeScript split stores, clearing that independent store
  leaves the complete bundle intact. Clear both at sign-out.
  A StoredTokenBundle exposes its JSON as a Secret only at the encryption
  boundary. The timestamp retains microseconds and the UTC offset.
- Rules 14 and 24. Secret::randomToken and Pbkdf2PasswordHasher::generateSalt
  accept a positive byte count up to 65536. The upper bound matches Web
  Crypto. Zero bytes cannot provide a credential or a salt.
- Use SystemClock for a stateless PSR-20 UTC clock. A ManualClock belongs
  to its fixture. AuthenticationRequest::satisfiedBy accepts a specific
  instant so the application and the server can use the same observation.

## Signing key rotation and budgets

- SigningKeys is the static and rotating provider. Construct a fresh ring
  with active signing keys first and previous public keys separately.
  Duplicate active key IDs are configuration errors. Previous keys are
  deduplicated by ID, current first. This prevents publishing
  two different keys under one lookup identifier.
- ClientTokenSizes::check signs representative claims and returns only
  algorithm and byte counts. Pass the same positive integer limits to
  ServerServices and JwtTokenGenerator. PHP_INT_MAX is the practical
  equivalent of an unbounded budget on the required 64-bit runtime.
  Actual issuance enforces the configured budgets independently. An
  oversized optional ID token on refresh is omitted with a PSR-3 warning.

## Browser cookie interoperability

- Use the shared AES-256-GCM envelopes and HKDF labels for pending
  requests and sessions. Their timestamps use epoch milliseconds.
  The encrypted session lifetime starts when the cookie is issued.
  A server-side binding has its own label and contains only state
  digests and times. Keep contexts unique and valid UTF-8.
- The first valid pair wins within a Cookie field. The PSR adapter
  rejects conflicting credentials across separate Cookie fields
  (rule 26, [#688](https://github.com/udibo/oauth2/issues/688)).
- The proxy retains repeated query parameters in order. If the fixed
  upstream URL supplies a name, its values replace all incoming values
  of that name. Validate the raw path before any normalization.
- PHP caps encrypted cookie values at 3800 bytes on both read and write
  (rule 26, [#688](https://github.com/udibo/oauth2/issues/688)).
  This leaves space for browser attributes. Keep large profiles in a
  server-side store. The BFF also enforces the original session lifetime
  across refreshes. Cookies from the earlier unreleased XChaCha prototype
  are invalid and require a new sign-in.

## PSR logging, delivery links and client state

- Rules 13, 14 and 24. RequestLogger takes a PSR-3 logger and an optional
  monotonic clock. Query values never reach the sink. Keep secrets out
  of parameter names and URL paths. Each nested PSR call writes its own
  line, since a worker can serve overlapping requests without a shared
  request stack (rule 26, [#687](https://github.com/udibo/oauth2/issues/687)).
- Rule 14. DeliveryUrl::buildTokenUrl returns a Secret and accepts paths
  under the configured application origin, including directory-relative
  paths. PHP rejects absolute and network-path overrides to prevent a
  delivery link sending credentials to a different host (rule 26, #687).
- SessionState::signedOut constructs a fresh snapshot. The PSR handler
  returns a null expiry hint for signed-in sessions without an expiry.
  Signed-out responses omit both expiry and logout hints.
- Rules 8 and 12. DirectClient::introspect requires confidential client
  authentication. Its JSON object preserves extension names. PHP refuses
  a missing or non-boolean active flag as an upstream failure (rule 26,
  #687), so a truthy string cannot authorize access.

## Grant helpers

- Rules 8 and 14. AuthenticatedClient::fromRequest parses a PSR-7 form
  once and returns the client and method. The server reuses the same
  authentication logic after endpoint parsing. A code reuse observer
  receives only the digest and the client, after confirmed revocation.
- Rule 24. Compose AuthorizationCodeServiceDefaults into a custom code
  store to obtain the same UUID generation and PSR-20 deadlines. Use
  ServerServices::generateAuthorizationCode only after authorization and
  redirect approval. The PSR handler performs both before calling it.
- RefreshTokenGrant::capAtFamilyExpiry returns an immutable deadline.
  Apply it to each expiry before signing so a signed token cannot
  outlive its family. AccessTokenExtensions::fromBinding returns null
  when neither a delegation nor a proof binding is present.
- Even direct calls to generateAuthorizationCode enforce requirePkce
  (rule 26, #687). A custom authorization page uses the same PKCE
  requirement as the PSR-15 endpoint.

## Resource policies

- Rules 11 and 12. A ResourcePolicyInterface gets the authenticated
  principals, optional effective audience, scope and grant identifier.
  GrantType or ExtensionGrant supplies the only context field. A configured
  allowlist remains an additional constraint. A policy can reject a missing
  indicator, including after consent or during token exchange.
- Redemption and rotation retain the original binding. After committing
  resource-bound code and refresh exchanges, verify the stored audience on
  both credentials. A missing record can mean concurrent revocation. Refuse
  the grant and attempt revocation without returning either credential.

## Grant configuration

- Rule 11. ServerServices::grantSettings uses the configured server
  clock. RefreshTokenGrant::issueFor controls which end-user grants
  may start refresh families. An empty list permits only rotation.
  Client credentials and delegated tokens never start families.
- PHP checks service requirements through the typed constructor and
  the atomic store interfaces, as Java does. There is no runtime table
  of method names. An extension grant receives the authenticated client
  and ordered form pairs without the client secret. The server owns
  response preparation before commit so a custom grant cannot skip it.

## Test passkeys

- Rules 1 and 14. The offline TestPasskeyAuthenticator takes public
  ceremony options and named overrides. It shares PasskeyAlgorithm with
  the verifier and rejects RSA, which the TypeScript test helper does
  not generate. ML-DSA requires the same provider support as verification.
  Each instance owns ephemeral keys and returns immutable public snapshots.
  Use a new instance for each simulated browser.
  In a statement map, strings are text and TestPasskeyBytes holds binary
  data. Nested maps are bounded to 16 levels. The signature counter uses
  the low 32 bits, matching the reference DataView setter.

## Authorization callbacks

- Rules 8, 12 and 14. DirectClient::exchangeAuthorizationCode takes the
  complete callback URL so URI, duplicate-field and issuer checks also run
  on the lower-level path. Configure a client per expected issuer and
  redirect URI. Only the browser's pending store may vary at exchange.
  The shorter callback returns just the TokenBundle. ExchangeResult also
  carries the continuation, max_age and prior session. The refresh token
  remains on TokenBundle. The standalone issuer check takes the raw
  query string to preserve repeated fields.
  Only callback emits session events. The low-level exchange preserves the
  original continuation for the caller to validate with ReturnTo::safe.

## BFF callback policy

- Rules 8 and 14. An optional onCallbackError receives a PSR-7 request
  and a BffCallbackError with an ErrorCode or OidcCallbackErrorCode and a fixed public description.
  The handler omits causes and issuer-supplied descriptions. It stamps
  no-store on the returned response. The default remains Problem Details.
- Rule 12. Bff::maxAgeSeconds is a constructor argument. A login records
  its value, including an explicit null for no limit. Only a legacy record
  with the field absent falls back to the current configuration. Check
  auth_time after signature verification and before resolving the user.
- Rules 8 and 14. A Strict session cookie stays off the cross-site callback.
  While other sign-ins are pending, a callback therefore appends the session
  it opened to the login-state cookie and the next callback ends it. The
  suffix is internal, so BrowserRequestsInterface never sees it. A sealed
  session cookie has no stored session to end and records nothing.

## Direct client grants and claims

- Rules 8 and 14. The synchronous client returns the client-credentials
  bundle to the caller and emits an authenticated event. The lower-level
  refresh exchange takes a Secret and an optional previously verified ID
  token. It returns only newly issued credentials and emits no session event.
  Use refresh with a TokenBundle to retain an unrotated refresh credential.
- Rules 12 and 16. Discovery, verified ID token claims and UserInfo return
  JSON objects. UserInfo takes the current TokenBundle and checks its
  verified subject. An old ID token can supply an additional equality
  constraint even after expiry. Only verifyIdToken authenticates new claims.

- Rules 6, 12 and 24. Bff copies fixed extraParams and the forwardedParams
  allowlist by value at construction. Browser names match exactly. Check
  reservations and configuration collisions without regard to ASCII case,
  and retain the strictest max_age when several spellings are pinned.
  An empty prompt preserves the endpoint default. An empty forwarded scope
  retains the configured default. Record permission to forward scope with
  max_age so leaving out openid cannot bypass a pinned freshness policy.

- Rule 26. In Symfony 7.4.26 the URL matcher can reject a malformed proxy
  path before the BFF receives the request. The bundle checks proxy.prefix
  on kernel.request before routing, using the core proxy path validator.
  On a dedicated kernel only, malformed paths select the configured BFF
  controller without sending a response. The firewall and BFF decide the
  outcome in order (CSRF, session, then path). Valid paths route normally.

### Client configuration and discovery

- Rules 12 and 26. DirectClient records null for an omitted max_age on
  new logins. It reserves Absent for older records. The token-returning
  callback checks a verified ID token against that age. The lower-level
  exchange returns the limit to the application, as it does to the BFF.
  The TypeScript standalone login can still omit the field entirely.
- Rules 8 and 26. For an issuer with a path, PHP also tries the RFC 8414
  location after the two issuer-relative documents the TypeScript client
  requests. This lets a default OAuth-only ServerServices instance serve
  a PHP client without enabling OpenID Connect. Every document must match
  the configured issuer. No shared scenario needs an exception.
- Pass null for both pending storage and redirect URI for a machine client.
  A fixed endpoint map can name only the operations the application uses.
  A missing endpoint fails at use, including a missing JWKS for an ID token.
- Pin acceptable ID and logout algorithms on DirectClient or Bff. Defaults
  are RS256 and ES256. An advertised list can only narrow the selection.
  Opting into ML-DSA requires native support at construction. Cache only
  public key material, including the AKP public bytes.
- Rules 20 and 26. PasskeyService accepts a trusted rateLimitKey at
  registration and sign-in start, using a window distinct from assertion
  checks. Applications supply the caller identity at their HTTP boundary.
  Like the Go handler the memory store caps live challenges at 10,000,
  reclaims expired entries when full and rejects overflow.

## Local APIs in a browser application

Under rules 8, 14, 17 and 22, Bff::protect and Bff::attachToken return
PSR-15 middleware. Both share the proxy's cookie store and refresh logic.
Protect passes the verified context on the original PSR-7 request so
application logging middleware does not see a synthesized credential.
AttachToken explicitly forwards the credential for a trusted verifier.
Downstream exceptions propagate to the application's error handler.

Rule 26 (#682). Like Hono and Axum, the session probe reports browser
sign-in state independently of token expiry. PHP retains its stricter
check on forwarding. If an access token has already expired and cannot
be refreshed, the BFF withholds it from middleware and the proxy. The
reference adapters leave expiry enforcement to the downstream verifier.
This avoids propagating a credential known to have expired to an API
that may have a different clock or apply a grace period.

Rule 26 (#682). Bff::readSession only reads state for server rendering.
It has no PSR-7 response on which to expire a cookie. PHP relies on
the bounded store and the browser cookie Max-Age to expire sessions,
and rejects over-age records on every read. Hono can set a clearing
cookie directly and Axum returns response cookies with the snapshot.
