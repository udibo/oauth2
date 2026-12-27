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
