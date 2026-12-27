# Vector and specification coverage

Regenerate with `php scripts/inventory.php --write`. CI checks every listed input against a distinct passing PHPUnit result and rejects unclassified files.

PHPUnit replays the shared vectors. SpecTest checks defaults, response headers, field presence and links to executable cases. The BFF and identity harnesses run the linked scenarios. Passkey parser differences follow the Rust expectations listed in PORTING.md.

## Replayed

- `basic-auth.json` (30 rows)
- `bff-auth-request-cookie.json` (2 rows)
- `bff-cookie-header.json` (15 rows)
- `bff-proxy-url.json` (50 rows)
- `bff-session-cookie.json` (5 rows)
- `bff.yaml`
- `check-answer.json` (24 rows)
- `check.yaml`
- `defaults.yaml`
- `endpoints.yaml`
- `error-responses.json` (8 rows)
- `errors.yaml`
- `exchange.yaml`
- `expiry.yaml`
- `grant-type.json` (22 rows)
- `identity.yaml`
- `jwk-thumbprint.json` (7 rows)
- `jws.json` (27 rows)
- `legacy-password-hashes.json` (22 rows)
- `metadata.yaml`
- `passkey-authenticator-data.json` (2 rows)
- `passkey-ceremonies.json` (38 rows)
- `passkeys.yaml`
- `password-credentials.json` (16 rows)
- `pbkdf2.json` (4 rows)
- `phc.json` (8 rows)
- `pkce.json` (13 rows)
- `presence.yaml`
- `private-address.json` (56 rows)
- `recovery-codes.json` (5 rows)
- `redirect-uri.json` (45 rows)
- `resource-indicator.json` (52 rows)
- `scope.json` (14 rows)
- `scope.yaml`
- `seal.json` (8 rows)
- `subject-expiry.json` (9 rows)
- `text.json` (56 rows)
- `text.yaml`
- `totp.json` (22 rows)
