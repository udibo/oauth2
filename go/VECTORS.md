# Shared vector coverage

The Go tests execute every row of `basic-auth.json`, `error-responses.json`, `pkce.json`, `scope.json`, `seal.json`, `pbkdf2.json`, `jwk-thumbprint.json`, `jws.json`, `resource-indicator.json`, `phc.json`, `recovery-codes.json`, `totp.json`, `passkey-authenticator-data.json` and all four `bff-*.json` files. The remaining fixture files and their implementation dependencies appear below.

| Fixture | Pending Go implementation |
| --- | --- |
| `legacy-password-hashes.json` | Identity credentials (#430) |
| `redirect-uri.json` | Crypto, encoding and resource helpers (#421) |
