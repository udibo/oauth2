# Extension reference: hooks and store traits

Use this reference when adapting the crates to your data and policy. It lists
the traits you implement and the builder methods that take them, grouped by
role, and says whether each one can stop a flow.

The behavior behind each row is shared with the TypeScript package and checked
by the shared [conformance suite](../../conformance/). The TypeScript
[extension reference](../../typescript/docs/extension-points.md) gives the exact
call points and what each failure answers; read its "throws" as "returns
`Err`".

## How errors work

- **Blocking** hooks and stores run inside the flow and can stop it: by their
  answer (`None`, `false`, a `Denied` variant, `Reject`) or by returning
  `Err`. A store or hook returns `ServiceError` (or the crate's
  `IdentityError`). An `OAuth2Error` it carries below 500 reaches the client
  where the spec allows; anything else becomes `server_error` at the edge, and
  its text is not sent.
- **Fire-and-forget** hooks report something that already happened, for audit
  or alerts. An `Err` from one is logged through `tracing` and changes
  nothing.
- Four answers are fixed by the spec whatever a store returns: client
  authentication fails as `invalid_client`, introspection as
  `{ "active": false }`, revocation as `200`, and the client lookup before the
  redirect URI is checked as `invalid_client` without a redirect.

Most store traits have a contract suite in `udibo-oauth2-testing`
(`run_<name>_contract_tests!`); run it against your implementation, as
[Test your integration](guides/testing.md) shows.

## Authorization server (`udibo_oauth2::authorization`)

| Trait or method                                                     | You provide                                                             | Control         |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------- | --------------- |
| `Resolver` (the server's resolver)                                  | Per-request services and context, from the request `Parts`              | blocks          |
| `ClientService`                                                     | Client lookup and secret checks                                         | blocks          |
| `UserService`                                                       | User lookup, and password checks for the deprecated password grant     | blocks          |
| `TokenStore`, `AuthorizationCodeTokenStore`, `DeviceCodeTokenStore`, `RefreshTokenStore` | Token storage; each grant needs its slice, which makes its exchange or rotation one atomic step | blocks |
| `TokenPolicy`                                                       | `accepted_scope`, token expiries, the refresh family cap                | blocks          |
| `TokenGenerator`                                                    | Access and refresh token strings                                        | blocks          |
| `ResourcePolicy`                                                    | Which RFC 8707 resources a request may name                             | blocks          |
| `AuthorizationCodeService`                                          | Code storage for the authorization code grant                           | blocks          |
| `DeviceAuthorizationService`                                        | Device and user codes for the device grant                              | blocks          |
| `AuthenticateUser`                                                  | Who is signing in at `/authorize` (`Authenticated`, `Respond`, `Denied`) | blocks          |
| `HandleConsent`                                                     | Whether the user grants the scope (`Approved`, `Denied`, `Respond`)     | blocks          |
| `UserClaims` (`user_claims`)                                        | ID token and UserInfo claims                                            | blocks          |
| `SigningKeyProvider` (`signing_keys`)                               | Signing keys and the public JWKS; unset turns OpenID Connect off        | blocks          |
| `IsPublicSuffix` (`is_public_suffix`)                               | The public-suffix check for wildcard redirect URIs; synchronous, no I/O | blocks          |
| `ChallengeMethods` (on the code grant)                              | Accepted PKCE methods; `S256` by default                                | blocks          |
| `CanIntrospect` (`can_introspect`)                                  | Which clients may introspect which tokens                               | blocks          |
| `IntrospectionClaims` (`introspection_claims`)                      | Extra introspection response members                                    | blocks          |
| `TokenExchangePolicy`                                               | Which RFC 8693 exchanges to allow                                       | blocks          |
| `OnTokenReuse` (`on_token_reuse`)                                   | Told when a replayed refresh token revoked its family                  | fire-and-forget |
| `OnCodeReuse` (`on_code_reuse`)                                     | Told when a replayed code revoked the tokens issued from it             | fire-and-forget |
| `OnRotatedOutRevocation` (`on_rotated_out_revocation`)              | Told when `/revoke` revoked a rotated-out refresh token's family        | fire-and-forget |
| `OnTokenExchange` (`on_exchange`)                                   | Told after a token exchange                                             | fire-and-forget |

## Resource server (`udibo_oauth2::resource`)

| Trait or method          | You provide                                                                   | Control |
| ------------------------ | ----------------------------------------------------------------------------- | ------- |
| `Resolver`               | The `TokenReader` and context for each request                                | blocks  |
| `TokenReader`            | Your own token lookup, or the provided JWKS, introspection and combined readers | blocks  |
| `JwtAccessTokenMapper`   | The client and user a verified JWT names                                      | blocks  |
| `IntrospectionMapper`    | The client and user an introspection answer names                             | blocks  |
| `HttpClient`             | The transport for JWKS, discovery and introspection; must honor `HttpLimits`  | blocks  |

A down issuer answers `temporarily_unavailable`, kept apart from an invalid
token (`invalid_token`).

## Identity (`udibo-oauth2-identity`)

| Trait or builder method                                    | You provide                                                        | Control         |
| ---------------------------------------------------------- | ------------------------------------------------------------------ | --------------- |
| `IdentityUserStore`                                        | Users and credentials in your database                             | blocks          |
| `LegacyPasswordVerifier` (`legacy_verifiers`)              | Checks for imported password hashes                                | blocks          |
| `UnknownIdentifierResolver` (`unknown_identifier_resolver`) | An account for an identifier your store does not know              | blocks          |
| `PasswordHasher`, `PasswordValidator` (`password_policy`)  | Hashing and password rules, such as the breached-password check    | blocks          |
| `DeliveryHook`, `CodeDeliveryHook` (`delivery`)            | Sending reset, verification, unlock and sign-in mail               | blocks          |
| `TokenFlowStore` (`tokens`)                                | Single-use mailed tokens                                           | blocks          |
| `OtpStore` (`sign_in_codes`)                               | One-time sign-in codes                                             | blocks          |
| `RateLimiter`, `RateLimitStore` (`rate_limiter`, `rate_limiters`) | Request rate limits, over shared storage                      | blocks          |
| `AccountLockout`, `LockoutStore` (`lockout`)               | Failed-sign-in lockout, over shared storage                        | blocks          |
| `RevocableSessionService`, `ListableSessionService` (`sessions`) | Revoking and listing app sessions                            | blocks          |
| `CaptchaProvider` (via `verify_captcha`)                   | A CAPTCHA check at your route                                      | blocks          |
| `MfaStore`                                                 | TOTP enrollments and recovery codes                                | blocks          |
| `PasskeyStore`, `PasskeyChallengeStore`                    | Passkey credentials and pending ceremonies                         | blocks          |
| `ExternalProvider`                                         | A sign-in provider beyond the built-in connectors                  | blocks          |
| `AppleClientSecretSource`                                  | Apple's client secret JWT                                          | blocks          |
| `IdentityEventHook` (`event_hook`)                         | Audit and alerts for every identity event                          | fire-and-forget |

## BFF (`udibo_oauth2::bff`, `udibo_oauth2_axum::bff`)

| Trait or builder method                            | You provide                                                            | Control         |
| -------------------------------------------------- | ---------------------------------------------------------------------- | --------------- |
| `SessionStore`                                     | Session storage                                                        | blocks          |
| `RefreshLockStore`, `RefreshLease`                 | One refresh per session across instances, with a lease that expires   | blocks          |
| `BackchannelLogoutStore`                           | Ending sessions named by a logout token                                | blocks          |
| `AuthRequestStorageFactory`                        | Pending sign-ins, per request                                          | blocks          |
| `ResolveUser` (`resolve_user`)                     | The session's user from your database                                  | blocks          |
| `ResolveOrigin` (`resolve_origin`)                 | The app's public origin behind a proxy                                 | blocks          |
| `LogoutTokenVerifier` (`BackchannelLogout::new`)   | Back-channel logout token checks; `BackchannelLogout::default()` uses the client's `verify_logout_token` | blocks          |
| `ProxyClient` (`BffRoutes::proxy`)                 | The HTTP client the proxy forwards with                                | blocks          |
| `OnCallbackError` (`on_callback_error`)            | The response to a failed callback, such as a redirect to your sign-in page | blocks          |
| `BffRoutes::on_error`                              | Told about each error the routes answer                                | fire-and-forget |

The axum identity routes take `on_authenticated` (blocks: it runs once sign-up
or sign-in succeeds, starts your session and gives the answer) and `on_error`
(fire-and-forget).

## Client (`udibo_oauth2::client`)

| Trait                   | You provide                                             | Control |
| ----------------------- | ------------------------------------------------------- | ------- |
| `TokenStorage`          | Where the access token lives                            | blocks  |
| `RefreshTokenStorage`   | Where the refresh token lives                           | blocks  |
| `AuthRequestStorage`    | Pending sign-ins between login and callback             | blocks  |
| `DiscoveryCache`        | Shared discovery documents; never keeps a failed load   | blocks  |
| `HttpClient`            | The transport; must honor `HttpLimits`                  | blocks  |

## Stability

A trait's or method's name and its error behavior are public API under the
[versioning policy](stability.md): renaming one, or adding a required trait
method, is breaking.
