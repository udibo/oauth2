# Keep session identifiers and TOTP bytes wrapped

`SessionData.sid`, `LogoutCriteria.sid` and `LogoutTokenSubject.sid` now
use `Option<SecretString>`. Use `.map(SecretString::from)` to wrap a
value read from storage and `sid.expose_secret()` only at an explicit
storage or protocol boundary. `LogoutCriteria::new` and session-store
lookup methods still accept the previous input types. Keep the stored
JSON keys and values unchanged. Existing encrypted cookies remain valid
with the same keys and expiry.

`GeneratedTotpSecret.secret` now holds `SecretBytes`. Pass
`generated.secret.expose_secret()` to code that needs the byte slice.
The base32 field, TOTP algorithm and enrollment URI keep their formats.
The token endpoint's typed response still writes the original ID token.
