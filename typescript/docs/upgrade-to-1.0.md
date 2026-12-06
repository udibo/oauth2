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

## Endpoints with a fixed answer ignore an application's error code

At client authentication, introspection, revocation and the client lookup
before the authorization endpoint validates the redirect URI, the spec fixes
the answer. An `OAuth2Error` below 500 thrown there by a client service,
token store, `canIntrospectToken` or `introspectionClaims` now gives that
fixed answer instead of passing through: `invalid_client`,
`{ "active": false }`, `200`, or `invalid_client` without a redirect. Any
other error, `temporarily_unavailable` included, is `server_error`.

**What to do:** nothing, unless you relied on a client service's or token
store's own error code reaching the client at these endpoints. To refuse a
token at introspection, return `false` from `canIntrospectToken`.

## The authorization endpoint answers POST

`ENDPOINT_METHODS.authorization` is now `["GET", "POST"]`, as OpenID Connect
Core section 3.1.2.1 requires, so `routes()` in the Hono and Express adapters
mounts `POST /authorize` too. A form-encoded POST is handled like the
equivalent GET.

**What to do:** nothing, unless you mount routes from `ENDPOINT_METHODS` and
something else already answers `POST /authorize` in your app.
