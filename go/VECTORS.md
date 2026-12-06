# Shared vector coverage

Go loads all 20 files in `conformance/vectors/`.

The Go tests execute every row of `basic-auth.json`, `error-responses.json`,
`pkce.json`, `scope.json`, `seal.json`, `pbkdf2.json`, `jwk-thumbprint.json`,
`jws.json`, `resource-indicator.json`, `phc.json`, `recovery-codes.json`,
`totp.json`, `passkey-authenticator-data.json`, `redirect-uri.json`,
`grant-type.json` and all
four `bff-*.json` files.

In `legacy-password-hashes.json` every bcrypt and scrypt row is verified.
The six Argon2 rows assert an unsupported format. Go's crypto package lacks
Argon2d and version 16 support. The fixture permits a language to omit a
format verifier. Imported Argon2 credentials remain tracked in #430.
