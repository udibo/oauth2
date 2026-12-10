# Extension reference: hooks and service Protocols

Use this reference when adapting the package to your data and policy. It lists
the Protocols you implement and the options that take them, grouped by role,
and says whether each one can stop a flow. Every Protocol is structural: any
class or function with the right signature fits, with no base class.

The behavior behind each row is shared with the TypeScript package and checked
by the shared [conformance suite](../../conformance/). The TypeScript
[extension reference](../../typescript/docs/extension-points.md) gives the exact
call points and what each failure answers; read its "throws" as "raises".

## How errors work

- **Blocking** hooks and services run inside the flow and can stop it: by
  their answer (`None`, `False`, a refusal value or a `Response`) or by
  raising. An `OAuth2Error` (or, in identity, an `IdentityError`) they raise
  with a status below 500 reaches the client where the spec allows; any other
  exception becomes `server_error` at the edge, and its text is not sent.
- **Fire-and-forget** hooks report something that already happened, for
  audit or alerts. An exception from one is logged to the package's logger
  (`udibo.oauth2.server`, `udibo.oauth2.bff`, `udibo.oauth2.identity`, ...)
  and changes nothing.
- Four answers are fixed by the spec whatever a service returns: client
  authentication fails as `invalid_client`, introspection as
  `{ "active": false }`, revocation as `200`, and the client lookup before the
  redirect URI is checked as `invalid_client` without a redirect.

Most service Protocols have a contract suite in
`udibo.oauth2.testing.contract` (`<Name>Contract`); run it against your
implementation, as [Test your integration](guides/testing.md) shows.

## Authorization server (`udibo.oauth2.server`)

| Protocol or option | You provide | Control |
| ------------------ | ----------- | ------- |
| `resolve` | Per-request services and context, from the `Request` | blocks |
| `ClientService` | Client lookup and secret checks | blocks |
| `UserService` | User lookup, and password checks for the deprecated password grant | blocks |
| `TokenStore`, `AuthorizationCodeTokenStore`, `DeviceCodeTokenStore`, `RefreshTokenStore` | Token storage; each grant needs its part, which makes its exchange or rotation one atomic step | blocks |
| `TokenPolicy` | `accepted_scope`, token expiries, the refresh family cap | blocks |
| `TokenGenerator` | Access and refresh token strings | blocks |
| `ResourcePolicy` (`resource_indicators`, on the grants) | Which RFC 8707 resources a request may name | blocks |
| `AuthorizationCodeService` | Code storage for the authorization code grant | blocks |
| `DeviceAuthorizationService` | Device and user codes for the device grant | blocks |
| `AuthenticateUser` (`authenticate_user`) | Who is signing in at `/authorize`: an `AuthenticatedUser`, a `Response`, or `None` | blocks |
| `HandleConsent` (`handle_consent`) | Whether the user grants the scope: a `ConsentDecision` or a `Response` | blocks |
| `OidcUserClaims` (`user_claims`) | ID token and UserInfo claims | blocks |
| `SigningKeyProvider` (`signing_keys`) | Signing keys and the public JWKS; unset turns OpenID Connect off | blocks |
| `EndSession` (`end_session`) | What RP-initiated logout does with your session | blocks |
| `IsPublicSuffix` (`is_public_suffix`) | The public-suffix check for wildcard redirect URIs; synchronous, no I/O | blocks |
| `challenge_methods` (on `AuthorizationCodeGrant`) | Accepted PKCE methods; `S256` by default | blocks |
| `can_introspect_token` | Which clients may introspect which tokens | blocks |
| `introspection_claims` | Extra introspection response members | blocks |
| `may_act`, `impersonation`, `allow_public_client` (on `TokenExchangeGrant`) | Which RFC 8693 exchanges to allow | blocks |
| `on_token_reuse` (on `RefreshTokenGrant`) | Told when a replayed refresh token revoked its family | fire-and-forget |
| `on_code_reuse` (on `AuthorizationCodeGrant`) | Told when a replayed code revoked the tokens issued from it | fire-and-forget |
| `on_rotated_out_revocation` | Told when `/revoke` revoked a rotated-out refresh token's family | fire-and-forget |
| `on_exchange` (on `TokenExchangeGrant`) | Told after each token exchange, refused ones included | fire-and-forget |

## Resource server (`udibo.oauth2.server`)

| Protocol or option | You provide | Control |
| ------------------ | ----------- | ------- |
| `resolve` | The services and context for each request | blocks |
| `TokenReader` | Your own token lookup, or the provided `JwksTokenReader`, `IntrospectionTokenReader` and `CombinedTokenReader` | blocks |
| `get_client`, `get_user` (on the token readers) | The client and user a verified JWT or introspection answer names | blocks |
| `HttpTransport` (`transport`, from `udibo.oauth2.transport`) | The transport for JWKS, discovery and introspection; must honor `HttpLimits` | blocks |

A down issuer answers `temporarily_unavailable`, kept apart from an invalid
token (`invalid_token`).

## Identity (`udibo.oauth2.identity`)

| Protocol or option | You provide | Control |
| ------------------ | ----------- | ------- |
| `IdentityUserStore` (`users`) | Users and credentials in your database | blocks |
| `LegacyPasswordVerifier` (`legacy_verifiers`, from `udibo.oauth2.identity.migration`) | Checks for imported password hashes | blocks |
| `ResolveUnknownIdentifier` (`resolve_unknown_identifier`) | An account for an identifier your store does not know | blocks |
| `PasswordHasher`, `PasswordValidator` (`passwords`, `password_policy`) | Hashing and password rules, such as the breached-password check | blocks |
| `DeliveryHook`, `CodeDeliveryHook` (`delivery`) | Sending reset, verification, unlock and sign-in mail | blocks |
| `TokenFlowStore` (through `tokens`) | Single-use mailed tokens | blocks |
| `OtpStore` (through `otp`) | One-time sign-in codes | blocks |
| `RateLimiter`, `RateLimitStore` (`rate_limiter`, `rate_limiters`) | Request rate limits, over shared storage | blocks |
| `AccountLockout`, `LockoutStore` (`lockout`) | Failed-sign-in lockout, over shared storage | blocks |
| `RevocableSessionService`, `ListableSessionService` (`sessions`) | Revoking and listing app sessions | blocks |
| `CaptchaProvider` | A CAPTCHA check at your route | blocks |
| `MfaStore` | TOTP enrollments and recovery codes | blocks |
| `PasskeyStore`, `PasskeyChallengeStore` | Passkey credentials and pending ceremonies | blocks |
| `ExternalProvider` (from `udibo.oauth2.identity.external`) | A sign-in provider beyond the built-in connectors | blocks |
| Apple's client secret factory | Apple's client secret JWT | blocks |
| `IdentityEventHook` (`on_event`) | Audit and alerts for every identity event | fire-and-forget |

The identity routes (`IdentityRoutes`, and the Django and Flask adapters)
take `on_authenticated`, which blocks: it runs once sign-up or sign-in
succeeds, starts your session and gives the answer.

## BFF (`udibo.oauth2.bff`)

| Protocol or option | You provide | Control |
| ------------------ | ----------- | ------- |
| `SessionStore` (`session_store`) | Session storage | blocks |
| `RefreshLockStore`, `RefreshLease` (on your `SessionStore`) | One refresh per session across instances, with a lease that expires | blocks |
| `BackchannelLogoutStore` | Ending sessions named by a logout token | blocks |
| `AuthRequestStorageFactory` (`auth_request_storage`) | Pending sign-ins, per request | blocks |
| `ResolveUser` (`resolve_user`) | The session's user from your database | blocks |
| `ResolveOrigin` (`resolve_origin`) | The app's public origin behind a proxy | blocks |
| `verify_logout_token` (on `BackchannelLogoutOptions`) | Back-channel logout token checks; by default the client's `verify_logout_token` | blocks |
| `transport` (on `bff.proxy`) | The HTTP transport the proxy forwards with | blocks |
| `OnCallbackError` (`on_callback_error`) | The response to a failed callback, such as a redirect to your sign-in page | blocks |

## Client (`udibo.oauth2.client`)

| Protocol | You provide | Control |
| -------- | ----------- | ------- |
| `TokenStorage` | Where the access token lives | blocks |
| `RefreshTokenStorage` | Where the refresh token lives | blocks |
| `AuthRequestStorage` | Pending sign-ins between login and callback | blocks |
| `DiscoveryCache` | Shared discovery documents; never keeps a failed load | blocks |
| `HttpTransport` | The transport; must honor `HttpLimits` | blocks |

## Stability

A Protocol's or option's name and its error behavior are public API under
the [versioning policy](stability.md): renaming one, or adding a required
Protocol method, is breaking.
