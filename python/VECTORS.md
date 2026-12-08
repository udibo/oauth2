# Shared vector and spec coverage

Every file in `conformance/vectors/` is either replayed by a Python test, row by row, or listed below with the issue that will replay it. `tests/test_zz_inventory.py` fails when a file is in neither place, or is listed here after a test loads it, so this list only shrinks.

## Replayed

None yet.

## Not yet replayed

- `basic-auth.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `bff-auth-request-cookie.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `bff-cookie-header.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `bff-proxy-url.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `bff-session-cookie.json` ([#705](https://github.com/udibo/oauth2/issues/705))
- `check-answer.json` ([#708](https://github.com/udibo/oauth2/issues/708))
- `error-responses.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `grant-type.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `jwk-thumbprint.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `jws.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `legacy-password-hashes.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `passkey-authenticator-data.json` ([#704](https://github.com/udibo/oauth2/issues/704))
- `pbkdf2.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `phc.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `pkce.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `private-address.json` ([#697](https://github.com/udibo/oauth2/issues/697))
- `recovery-codes.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `redirect-uri.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `resource-indicator.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `scope.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `seal.json` ([#695](https://github.com/udibo/oauth2/issues/695))
- `text.json` ([#694](https://github.com/udibo/oauth2/issues/694))
- `totp.json` ([#695](https://github.com/udibo/oauth2/issues/695))

## Spec files not yet checked

Each `spec/*.yaml` file is loaded by a test that compares the package with it, or listed here.

- `bff.yaml` ([#705](https://github.com/udibo/oauth2/issues/705))
- `check.yaml` ([#708](https://github.com/udibo/oauth2/issues/708))
- `defaults.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `endpoints.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `errors.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `exchange.yaml` ([#701](https://github.com/udibo/oauth2/issues/701))
- `expiry.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `metadata.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `passkeys.yaml` ([#704](https://github.com/udibo/oauth2/issues/704))
- `presence.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `scope.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
- `text.yaml` ([#694](https://github.com/udibo/oauth2/issues/694))
