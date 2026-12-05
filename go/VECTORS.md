# Shared vector coverage

The Go tests execute every row of `basic-auth.json`, `error-responses.json`, `pkce.json` and `scope.json`. The remaining fixture files and their implementation dependencies appear below.

| Fixture | Pending Go implementation |
| --- | --- |
| `bff-auth-request-cookie.json` | BFF cookie and proxy support (#432) |
| `bff-cookie-header.json` | BFF cookie and proxy support (#432) |
| `bff-proxy-url.json` | BFF cookie and proxy support (#432) |
| `bff-session-cookie.json` | BFF cookie and proxy support (#432) |
| `jwk-thumbprint.json` | Crypto, encoding and resource helpers (#421) |
| `jws.json` | Crypto, encoding and resource helpers (#421) |
| `legacy-password-hashes.json` | Identity credentials (#430) |
| `passkey-authenticator-data.json` | WebAuthn parser (#431) |
| `pbkdf2.json` | Crypto, encoding and resource helpers (#421) |
| `phc.json` | Identity credentials (#430) |
| `recovery-codes.json` | Identity credentials (#430) |
| `redirect-uri.json` | Crypto, encoding and resource helpers (#421) |
| `resource-indicator.json` | Crypto, encoding and resource helpers (#421) |
| `seal.json` | Crypto, encoding and resource helpers (#421) |
| `totp.json` | Identity credentials (#430) |
