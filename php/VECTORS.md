# Vector and specification coverage

Regenerate with `php scripts/inventory.php --write`. CI rejects missing or unclassified files.

PHPUnit replays the shared vectors. SpecTest checks defaults, response headers, field presence and links to executable cases. The BFF and identity harnesses run the linked scenarios. Passkey parser differences follow the Rust expectations listed in PORTING.md.

## Replayed

- `basic-auth.json`
- `bff-auth-request-cookie.json`
- `bff-cookie-header.json`
- `bff-proxy-url.json`
- `bff-session-cookie.json`
- `bff.yaml`
- `check-answer.json`
- `check.yaml`
- `defaults.yaml`
- `endpoints.yaml`
- `error-responses.json`
- `errors.yaml`
- `exchange.yaml`
- `expiry.yaml`
- `grant-type.json`
- `identity.yaml`
- `jwk-thumbprint.json`
- `jws.json`
- `legacy-password-hashes.json`
- `metadata.yaml`
- `passkey-authenticator-data.json`
- `passkey-ceremonies.json`
- `passkeys.yaml`
- `pbkdf2.json`
- `phc.json`
- `pkce.json`
- `presence.yaml`
- `private-address.json`
- `recovery-codes.json`
- `redirect-uri.json`
- `resource-indicator.json`
- `scope.json`
- `scope.yaml`
- `seal.json`
- `text.json`
- `text.yaml`
- `totp.json`
