# Wrap credentials in Python models

Pass `Secret(value)` for a present `SessionData.sid` or
`LogoutTokenSubject.sid`. Use `sid.equals(value)` to compare it.
`destroy_by_logout` still takes a string for lookup. Existing stores
can keep using `stored_session_data` and `restore_session_data` with
the same persisted fields.

Custom identity providers receive `ExternalProfileInput.code` as a
`Secret`. Both `ExternalProfileInput` and `ExternalAuthorizationUrlInput`
carry an optional `Secret` for `code_verifier`. Call `callback.code.expose()`
when building the token request. Check for `None` before exposing a verifier.

Replace `generated.secret` with `generated.expose_bytes()` where a TOTP
consumer needs key bytes. `GeneratedTotpSecret` holds only the wrapped
`base32` value and decodes the bytes on demand.
