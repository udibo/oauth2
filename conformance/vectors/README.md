# Shared test vectors

JSON fixtures with exact answers for the pure functions every implementation
shares. Each language loads every file in its own unit tests; the TypeScript
loader is `typescript/src/vectors.test.ts`, and it fails when a file here has
no loader.

| File | Covers |
| --- | --- |
| `subject-expiry.json` | Signed token-exchange subject expiry. Check at Unix second 1000. Only a verified `iss` matching a nonblank `allow` exactly may omit `exp`. Ports that reject blank configuration must reject the `blank` case at setup. |
| `pkce.json` | PKCE `S256` challenges, including RFC 7636 appendix B, and code verifier validation. |
| `jwk-thumbprint.json` | RFC 7638 thumbprints for RSA, EC and OKP keys, including the RFC's own examples. |
| `jws.json` | Compact JWS: deterministic RS256 signing, and ES256 and RS256 verification, including alg `none`, a mismatched alg, a wrong key, tampering, expiry, wrong issuer or audience, `nbf`, `typ`, missing RFC 9068 claims and ID-token-only claims. |
| `password-credentials.json` | Native credentials produced by every writer and replayed by all eight readers. |
| `pbkdf2.json` | PBKDF2-HMAC-SHA-256 password hashes at 100000 and 600000 iterations. |
| `phc.json` | PHC string parsing. |
| `legacy-password-hashes.json` | bcrypt, argon2 and scrypt hashes an account import may carry, for languages that ship those verifiers. |
| `totp.json` | TOTP codes, including every RFC 6238 appendix B vector. |
| `passkey-authenticator-data.json` | What each language's passkey parser reads from authenticator data, with per-language expectations where they differ on purpose: the malformed Ed25519 key Firefox 117 sent is accepted by TypeScript and refused by Rust. |
| `passkey-ceremonies.json` | Whole passkey registrations and sign-ins replayed through each language's passkey service: browser responses captured for py_webauthn's own tests (an independent implementation, BSD-3-Clause, license in `third-party/py_webauthn-LICENSE`) and negatives derived from them, such as another origin, challenge or key, an altered signature, a sign count that does not grow and a changed backup-eligible flag, plus encodings two parsers could read differently (CBOR, client data JSON, COSE keys and DER signatures) that `spec/passkeys.yaml` rules name. |
| `recovery-codes.json` | Recovery code format, normalization and stored hash. |
| `bff-auth-request-cookie.json` | BFF pending sign-in cookies sealed by TypeScript and by Rust, which each language must open to exactly the same records. |
| `bff-cookie-header.json` | Which value a BFF reads for a cookie name from a `Cookie` header with duplicates, quotes, escapes and malformed pairs. |
| `bff-proxy-url.json` | Which upstream URL a BFF proxy forwards an inbound path and query to, and which paths it refuses: dot segments plain, encoded and behind backslashes, leading `//`, absolute-form targets, encoded separators, malformed escapes and pinned base query parameters. |
| `bff-session-cookie.json` | BFF session cookies from TypeScript and Rust, plus a session from the Python 0.6.1 wheel that each port must read, renew and reopen without losing fields. |
| `seal.json` | Values sealed with AES-256-GCM under an HKDF-derived key, plus values that must fail to open. |
| `redirect-uri.json` | Redirect URI matching: exact, loopback IP literals with any port, and wildcard host patterns with Public Suffix List rules. |
| `scope.json` | Scope string parsing. |
| `basic-auth.json` | HTTP Basic client credential parsing and encoding. |
| `error-responses.json` | Error bodies in the RFC 6749 and RFC 9457 problem details formats. |
| `grant-type.json` | `grant_type` syntax and which values are the library's known grant types, compared by exact string. |
| `resource-indicator.json` | Resource indicator syntax: which single `resource` values are accepted and kept exactly, including IPv6, IPvFuture and zone-identifier hosts. |
| `check-answer.json` | Which check endpoint answers `checkPermissions` accepts and what it returns, per the rules in `spec/check.yaml`: a missing subject, another resource, or an asked permission without a `true` or `false` answer is refused. |

Each file has a `description` that states the rules a loader needs. The keys
in `jws.json` are test keys; never use them anywhere else.

Duplicate form and query parameters are refused per endpoint, which is HTTP
behavior, so those cases belong to the protocol scenarios rather than here.

Values whose output is randomized, such as an ES256 signature or a sealed
value, were produced once by the TypeScript package and are fixed here. A new
implementation must open or verify them, and should also check that what it
produces opens or verifies in TypeScript.
