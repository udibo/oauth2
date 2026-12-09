# Shared vector and spec coverage

Every file in `conformance/vectors/` is either replayed by a Python test, row by row, or listed below with the issue that will replay it. `tests/test_zz_inventory.py` fails when a file is in neither place, or is listed here after a test loads it, so this list only shrinks.

## Replayed

- `basic-auth.json`, `error-responses.json`, `grant-type.json`, `pkce.json`, `scope.json`, `text.json`: `tests/test_vectors_values.py`
- `redirect-uri.json`, `resource-indicator.json`: `tests/test_redirect_uri.py`
- `private-address.json`: `tests/test_transport.py`
- `jwk-thumbprint.json`, `legacy-password-hashes.json`, `pbkdf2.json`, `phc.json`, `recovery-codes.json`, `seal.json`, `totp.json`: `tests/test_crypto.py`; the argon2 and scrypt rows of `legacy-password-hashes.json` also go through the built-in verifiers in `tests/test_migration.py` (Python ships no bcrypt verifier, so its rows are only loaded)
- `jws.json`: `sign` and `signature_valid` in `tests/test_crypto.py`, `accepted` in `tests/test_token_readers.py`

## Not yet replayed

- `bff-auth-request-cookie.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `bff-cookie-header.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `bff-proxy-url.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `bff-session-cookie.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `check-answer.json` ([#708](https://github.com/udibo/oauth2/issues/708))
- `passkey-authenticator-data.json` ([#704](https://github.com/udibo/oauth2/issues/704))

## Spec files not yet checked

Each `spec/*.yaml` file is loaded by a test that compares the package with it, or listed here.

- `bff.yaml` ([#705](https://github.com/udibo/oauth2/issues/705))
- `check.yaml` ([#708](https://github.com/udibo/oauth2/issues/708))
- `exchange.yaml` ([#701](https://github.com/udibo/oauth2/issues/701))
- `identity.yaml` ([#703](https://github.com/udibo/oauth2/issues/703): identity error codes, defaults and rules, checked when `IdentityService` lands)
- `metadata.yaml` ([#700](https://github.com/udibo/oauth2/issues/700): checked against the served metadata document)
- `passkeys.yaml` ([#704](https://github.com/udibo/oauth2/issues/704))
- `presence.yaml` ([#704](https://github.com/udibo/oauth2/issues/704): checked once both three-state fields exist; `RecordedMaxAge` is in place)
