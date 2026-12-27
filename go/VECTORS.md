# Shared vector coverage

Go loads all 26 files in `conformance/vectors/`.

The Go tests execute every row of `basic-auth.json`, `error-responses.json`,
`pkce.json`, `scope.json`, `seal.json`, `pbkdf2.json`, `password-credentials.json`,
`jwk-thumbprint.json`,
`jws.json`, `subject-expiry.json`, `resource-indicator.json`, `phc.json`, `recovery-codes.json`,
`totp.json`, `passkey-authenticator-data.json`, `passkey-ceremonies.json`, `redirect-uri.json`,
`grant-type.json`, `check-answer.json`, `private-address.json`, `text.json` and all
four `bff-*.json` files.

Go verifies every bcrypt, scrypt and Argon2 row in
`legacy-password-hashes.json`, including Argon2d, Argon2i and Argon2id,
versions 16 and 19, and wrong-password cases.
