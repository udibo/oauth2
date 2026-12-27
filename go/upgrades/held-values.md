# Wrap credentials in Go models

Use `oauth2.NewSecret(value)` and handle its error before setting
`PermissionCheck.AccessToken`, `external.ProfileInput.Code` or
`external.ProfileInput.CodeVerifier`. Pass an existing `oauth2.Secret`
through unchanged. In a custom connector call `input.Code.Expose()` when
constructing the token request.

After `StartDeviceAuthorization`, display `start.UserCode.Expose()` and
pass `start.DeviceCode.Expose()` to `PollDeviceToken`. The optional
`start.VerificationURIComplete` also carries the code. Check `IsEmpty()`
before exposing that URI for the user.

`bff.Session.SID` now uses `oauth2.Secret` and `oauth2.LogoutSubject.SID`
uses `*oauth2.Secret`. Set the latter to `nil` when the claim is absent.
Use `Equal` or `EqualString` when matching a present, nonempty ID. Keep using
`session.Stored()` and `stored.Restore()` for persistence. The explicit
`bff.StoredSession.Logout` representation is now a `*bff.StoredLogoutBinding`
with the same JSON keys. Generic session JSON omits cached user claims,
which can contain the ID. Store lookup arguments remain strings.
