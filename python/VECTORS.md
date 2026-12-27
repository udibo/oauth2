# Shared vector and spec coverage

Every file in `conformance/vectors/` is either replayed by a Python test, row by row, or listed below with the issue that will replay it. `tests/test_zz_inventory.py` fails when a file is in neither place, or is listed here after a test loads it, so this list only shrinks.

## Replayed

- `basic-auth.json`, `error-responses.json`, `grant-type.json`, `pkce.json`, `scope.json`, `text.json`: `tests/test_vectors_values.py`
- `redirect-uri.json`, `resource-indicator.json`: `tests/test_redirect_uri.py`
- `private-address.json`: `tests/test_transport.py`
- `password-credentials.json` is replayed by `tests/test_native_password_vectors.py`.
- `jwk-thumbprint.json`, `legacy-password-hashes.json`, `pbkdf2.json`, `phc.json`, `recovery-codes.json`, `seal.json`, `totp.json`: `tests/test_crypto.py`; the argon2 and scrypt rows of `legacy-password-hashes.json` also go through the built-in verifiers in `tests/test_migration.py` (Python ships no bcrypt verifier, so its rows are only loaded)
- `bff-cookie-header.json`: `tests/test_bff_cookies.py`; `bff-proxy-url.json`: `tests/test_bff_proxy.py`; `bff-session-cookie.json`: `tests/test_bff_session_store.py`; `bff-auth-request-cookie.json`: `tests/test_bff_auth_request_store.py`
- `subject-expiry.json` is replayed by `tests/test_token_exchange_grant.py`.
- `jws.json`: `sign` and `signature_valid` in `tests/test_crypto.py`, `accepted` in `tests/test_token_readers.py`
- `passkey-ceremonies.json`: `tests/test_passkey_ceremony_vectors.py`
- `check-answer.json`: `tests/test_check_vectors.py`, which also checks every `spec/check.yaml` rule is exercised

## Not yet replayed

None.

## Spec files not yet checked

Each `spec/*.yaml` file is loaded by a test that compares the package with it, or listed here.

None.

