# Wrap credentials in Java models

Recompile callers of `SessionData`, `LogoutCriteria`,
`DeviceAuthorizationResponse` and `GeneratedTotpSecret`. Pass
`Secret.ofNullable(sid)` to `withSid` or the session and logout constructors.
Use `Secret.same(a, b)` to compare optional secrets. Store lookup arguments
remain strings and the sealed cookie format is unchanged.

When constructing a `DeviceAuthorizationResponse`, pass `Secret.of(userCode)`
and `Secret.ofNullable(verificationUriComplete)`. Keep `verificationUri` as
a string. A call such as `userCode.equals(response.userCode())` with a
`String` receiver still compiles and always returns false. Wrap the value
and use `Secret.same` instead.

For device authorization, display `response.userCode().expose()`. If
`response.verificationUriComplete()` is present, expose it only to show
the user that URI. It also carries the code.

Use `generated.exposeBytes()` in place of `generated.secret()` to obtain
a fresh copy of the TOTP key. The model holds the wrapped `base32()`
value and decodes bytes on demand.

## Recompile password record patterns

If you deconstruct password parameters in a switch or an `instanceof` check,
replace `PasswordHashParams(var algorithm, var iterations)` with
`PasswordHashParams(var algorithm, var iterations, var settings)`. The
two-argument constructor still works. It sets `settings` to `null`, which
is how to read older PBKDF2 rows. An empty string is a different value.

Store and compare the nullable settings with the other credential fields.
Before enabling a new format, deploy [readers for both formats](../docs/guides/migrate-passwords.md#moving-between-native-password-formats)
everywhere, including the rollback build. Keep the existing write format
until that rollout is complete.
