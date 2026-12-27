# Provider session identifiers and generated keys

In session data and verified logout subjects, change `sid: value` to
`sid: new Secret(value)` for a present identifier. A cached profile can also
hold the wrapped identifier. Keep the lookup passed to `destroyByLogout`
plain. For a custom store use `matchesLogout`, `storedSessionData` and
`restoreSessionData`. The browser response and stored JSON keep the previous
fields and values. Test an old session without `sid` as well as a new one.

Use `generateTotpSecret().secret.expose()` when a cryptographic operation
requires bytes. Each call returns a copy. The base32 field remains a
`Secret`. The development provider's admin token now also needs explicit
exposure at the request boundary. Cookie key inputs stay unchanged.

Review each use manually. Adding an exposure call to every access would
also expose credentials in logs.
