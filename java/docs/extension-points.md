# Extension reference: hooks and store interfaces

Use this reference when adapting the library to your data and policy. It
lists the interfaces you implement and the builder methods that take them,
grouped by role, and says whether each one can stop a flow.

The behavior behind each row is shared with the TypeScript package and checked
by the shared [conformance suite](../../conformance/). The TypeScript
[extension reference](../../typescript/docs/extension-points.md) gives the exact
call points and what each failure answers.

## How errors work

- **Blocking** hooks and stores run inside the flow and can stop it: by their
  answer (`null`, `false`, an empty `Optional`, a refusing `ConsentDecision`
  or `ScopeDecision.Reject`) or by throwing. Their methods declare
  `throws Exception`. An `OAuth2Exception` below 500 reaches the client where
  the spec allows (an `IdentityException` does the same in the identity
  routes); anything else becomes `server_error` at the edge, and its message
  is not sent. `InterruptedException` is cancellation and propagates.
- **Fire-and-forget** hooks report something that already happened, for audit
  or alerts. An exception from one is logged through `System.Logger` by its
  class name, without its message, and changes nothing.
- Four answers are fixed by the spec whatever a store returns: client
  authentication fails as `invalid_client`, introspection as
  `{"active": false}`, revocation as `200`, and the client lookup before the
  redirect URI is checked as `invalid_client` without a redirect.

Most store interfaces have a contract suite in `udibo-oauth2-testing`
(`com.udibo.oauth2.testing.contract`, one `...Contract` JUnit interface per
store); implement it in a test class against your store, as
[Test your integration](guides/testing.md) shows.

## Authorization server (`com.udibo.oauth2`)

| Interface or builder method                                         | You provide                                                             | Control         |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------- | --------------- |
| `AuthorizationServer.ContextResolver` (`AuthorizationServer.builder(resolver)`) | Per-request services and context                              | blocks          |
| `ClientService`                                                     | Client lookup and secret checks                                         | blocks          |
| `UserService`                                                       | User lookup, and password checks for the deprecated password grant     | blocks          |
| `TokenStore`, `AuthorizationCodeTokenStore`, `DeviceCodeTokenStore`, `RefreshTokenStore` | Token storage; each grant's services type names its slice, which makes its exchange or rotation one atomic step | blocks |
| `TokenPolicy`                                                       | `acceptedScope`, token expiries, the refresh family cap                 | blocks          |
| `TokenGenerator`                                                    | Access and refresh token values                                         | blocks          |
| `ResourcePolicy` (`resourceIndicators` on a grant)                  | Which RFC 8707 resources a request may name                             | blocks          |
| `AuthorizationCodeService`                                          | Code storage for the authorization code grant                           | blocks          |
| `DeviceAuthorizationService`                                        | Device and user codes for the device grant                              | blocks          |
| `UserAuthenticator` (passed to `authorize`)                         | Who is signing in at `/authorize`, or the response that asks them       | blocks          |
| `ConsentHandler` (passed to `authorize`)                            | Whether the user grants the scope, as a `ConsentDecision`               | blocks          |
| `UserClaims` (`userClaims`)                                         | ID token and UserInfo claims                                            | blocks          |
| `SigningKeyProvider` (`signingKeys`)                                | Signing keys and the public JWKS; unset turns OpenID Connect off        | blocks          |
| `EndSessionHandler` (`endSession`)                                  | RP-initiated logout at the end-session endpoint                         | blocks          |
| `RedirectUris.IsPublicSuffix` (`isPublicSuffix`)                    | The public-suffix check for wildcard redirect URIs; no I/O              | blocks          |
| `challengeMethods` (on `AuthorizationCodeGrant`)                    | Accepted PKCE methods; `S256` by default                                | blocks          |
| `AuthorizationServer.IntrospectionPolicy` (`canIntrospectToken`)    | Which clients may introspect which tokens                               | blocks          |
| `AuthorizationServer.IntrospectionClaims` (`introspectionClaims`)   | Extra introspection response members                                    | blocks          |
| `TokenExchangeGrant.ExchangePolicy` (`mayAct`, `impersonation`), `PublicClientPolicy` (`allowPublicClient`) | Which RFC 8693 exchanges to allow    | blocks          |
| `RefreshTokenGrant.TokenReuseHook` (`onTokenReuse`)                 | Told when a replayed refresh token revoked its family                  | fire-and-forget |
| `AuthorizationCodeGrant.CodeReuseHook` (`onCodeReuse`)              | Told when a replayed code revoked the tokens issued from it             | fire-and-forget |
| `AuthorizationServer.RotatedOutRevocationHook` (`onRotatedOutRevocation`) | Told when `/revoke` revoked a rotated-out refresh token's family  | fire-and-forget |
| `TokenExchangeGrant.ExchangeAudit` (`onExchange`)                   | Told after a token exchange                                             | fire-and-forget |

## Resource server (`com.udibo.oauth2`)

| Interface or builder method | You provide                                                                     | Control |
| --------------------------- | ------------------------------------------------------------------------------- | ------- |
| `TokenReader`               | Your own token lookup, or the provided `JwksTokenReader`, `IntrospectionTokenReader` and `CombinedTokenReader` | blocks  |
| `ClaimProjection` (`client`, `user` on the readers) | The client and user a verified JWT or introspection answer names | blocks  |
| `HttpTransport` (`transport`) | The transport for JWKS, discovery and introspection; must honor `HttpLimits` | blocks  |
| `scopeSatisfies` (on `ResourceServer`) | Whether a token's scope satisfies a required one               | blocks  |
| `DpopReplayStore` (in `DpopVerifier`) | Seen DPoP proofs, over shared storage                            | blocks  |

A down issuer answers `temporarily_unavailable`, kept apart from an invalid
token (`invalid_token`). For one resource server per tenant, build one
`ResourceServer` per tenant and pick it per request.

## Identity (`udibo-oauth2-identity`)

| Interface or builder method                                | You provide                                                        | Control         |
| ---------------------------------------------------------- | ------------------------------------------------------------------ | --------------- |
| `IdentityUserStore`                                        | Users and credentials in your database                             | blocks          |
| `LegacyPasswordVerifier` (`legacyVerifiers`)               | Checks for imported password hashes                                | blocks          |
| `IdentityService.UnknownIdentifierResolver` (`resolveUnknownIdentifier`) | An account for an identifier your store does not know | blocks          |
| `PasswordHasher` (`passwords`), `PasswordValidator` (in `passwordPolicy`) | Hashing and password rules, such as the breached-password check | blocks |
| `DeliveryHook`, `CodeDeliveryHook` (`delivery`, `EmailOtpService`) | Sending reset, verification, unlock and sign-in mail       | blocks          |
| `TokenFlowStore` (`tokens`)                                | Single-use mailed tokens                                           | blocks          |
| `OtpStore` (`EmailOtpService.builder`, `otp`)              | One-time sign-in codes                                             | blocks          |
| `RateLimiter`, `RateLimitStore` (`rateLimiter`, `rateLimiters`) | Request rate limits, over shared storage                      | blocks          |
| `AccountLockout`, `LockoutStore` (`lockout`)               | Failed-sign-in lockout, over shared storage                        | blocks          |
| `RevocableSessionService`, `ListableSessionService` (`sessions`) | Revoking and listing app sessions                            | blocks          |
| `CaptchaProvider` (via `Captcha.verify`)                   | A CAPTCHA check at your route                                      | blocks          |
| `MfaStore` (`MfaService`)                                  | TOTP enrollments and recovery codes                                | blocks          |
| `PasskeyStore`, `PasskeyChallengeStore` (`PasskeyService.builder`) | Passkey credentials and pending ceremonies                 | blocks          |
| `external.ExternalProvider`                                | A sign-in provider beyond the built-in connectors                  | blocks          |
| `external.AppleClientSecretFactory`                        | Apple's client secret JWT                                          | blocks          |
| `IdentityEventHook` (`onEvent`)                            | Audit and alerts for every identity event                          | fire-and-forget |

`IdentityRoutes` takes `onAuthenticated` (blocks: it runs once sign-up or
sign-in succeeds, starts your session and gives the answer) and
`sessionUserId` (blocks: the signed-in user for routes that need one).

## BFF (`com.udibo.oauth2.bff`)

| Interface or builder method                        | You provide                                                            | Control |
| -------------------------------------------------- | ---------------------------------------------------------------------- | ------- |
| `SessionStore`, `BoundedSessionStore`              | Session storage                                                        | blocks  |
| `RefreshLockStore`, `RefreshLease`                 | One refresh per session across instances, with a lease that expires   | blocks  |
| `BackchannelLogoutStore`                           | Ending sessions named by a logout token                                | blocks  |
| `AuthRequestStorageFactory`                        | Pending sign-ins, per request                                          | blocks  |
| `ResolveUser` (`resolveUser`)                      | The session's user from your database                                  | blocks  |
| `ResolveOrigin` (`resolveOrigin`)                  | The app's public origin behind a proxy                                 | blocks  |
| `LogoutTokenVerifier` (`backchannelLogout(BackchannelLogout.of(...))`) | Back-channel logout token checks                   | blocks  |
| `HttpTransport` (in `ProxyOptions`)                | The transport the proxy forwards with                                  | blocks  |
| `OnCallbackError` (`onCallbackError`)              | The response to a failed callback, such as a redirect to your sign-in page | blocks  |

## Client (`com.udibo.oauth2`)

`DirectClient` holds configuration only; a user's tokens live in a
`ClientSession` or a store you own.

| Interface               | You provide                                                        | Control |
| ----------------------- | ------------------------------------------------------------------ | ------- |
| `ClientCredentialStore`, `ClientCredentialLease` (`DirectClient.openSession`) | Where a session's tokens live, with one writer at a time | blocks  |
| `AuthRequestStorage`    | Pending sign-ins between login and callback                        | blocks  |
| `DiscoveryCache` (`discoveryCache`) | Shared discovery documents; never keeps a failed load  | blocks  |
| `HttpTransport` (`transport`) | The transport; must honor `HttpLimits`                       | blocks  |
| `ClientSession.subscribe` | Told when the session's credential changes                       | fire-and-forget |

## Stability

An interface's or method's name and its error behavior are public API under
the [versioning policy](stability.md): renaming one, or adding an abstract
method, is breaking.
