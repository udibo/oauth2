# Changes on the way to 1.0

Releases after 0.104 settle what the package sends on the wire before 1.0
fixes it. Each section below names a change that can alter what your
application observes, the release that made it, and what to do about it.
Read it when you upgrade from 0.104 or later; the
[cross-language standard upgrade](upgrade-to-the-standard.md) covers 0.103
and earlier.

## Error responses carry only the headers the spec allows

An OAuth error response now carries only `Cache-Control`, `Pragma` and
`WWW-Authenticate`, plus `DPoP-Nonce` on `use_dpop_nonce` and `Retry-After`
on `temporarily_unavailable`. `toOAuth2Error` removes every other header from
the error in place, so `createErrorResponse`, `handleError` and every
endpoint of `AuthorizationServer` drop it. An application error can no longer
add `Set-Cookie`, `Location` or a custom header to an error response.

**What to do:** if you set another header on an `OAuth2Error`, set it on the
`Response` after the library builds it instead.
