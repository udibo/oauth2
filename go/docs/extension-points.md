# Extension reference

Every interface and hook you supply to the Go module, what it is for, and what happens when it fails. The package documentation (`go doc`) has the exact signatures.

An error returned from any store or hook answers the request with `server_error` and logs the cause. The client never sees your error text. To refuse a request on purpose, return the refusal value in the table below, such as `false` or a nil model, not an error.

## Authorization server

| Interface or hook | Supply it to | Purpose | Refuses by |
| --- | --- | --- | --- |
| `ServerClients` | `ServerServices.Clients` | Look up registrations and verify client secrets | nil registration; `false` from `VerifyClientSecret` |
| `TokenStore`, `RefreshTokenStore` | `ServerServices` | Save, find and revoke tokens; rotate refresh tokens atomically | nil token |
| `AuthorizationCodeStore` | `ServerServices.AuthorizationCodes` | Save codes and consume each exactly once | nil code |
| `DeviceAuthorizationStore` | `ServerServices.DeviceCodes` | Device codes, user codes and their approval | zero key |
| `TokenPolicy` | `ServerServices.Policy` | Lifetimes and the scope each grant may receive | a `RejectScope` decision (`invalid_scope`) |
| `TokenGenerator` | `ServerServices.Generator` | Opaque or JWT access token values | — |
| `ResourcePolicy` | `ServerServices.ResourcePolicy` or a grant | Which RFC 8707 resources a client may target; resource indicators are off without one | `false` (`invalid_target`) |
| `AuthorizationCodeGrant.Approve` | The grant | Sign the user in and ask for consent in your own pages | an approval with no user (`access_denied`) |
| `PasswordGrant.Authenticate` | The grant | Check a username and password | nil user (`invalid_grant`) |
| `CanIntrospect` | Server options | Which tokens a client may introspect; any confidential client by default | `false` (`active: false`) |
| `IntrospectionClaims` | Server options | Extra introspection members for authorized clients | — |
| `UserClaims` | Server options | Profile claims for ID tokens, JWT access tokens and UserInfo | — |
| `UserInfoClaims` | Server options | UserInfo claims when they differ from `UserClaims` | — |
| `EndSession`, `HandleEndSession` | Server options | End the user's session on RP-initiated logout | — |
| `DPoPReplayStore` | `Replay` | Spend each DPoP proof ID once | — |
| `Clock` | Everywhere | The current time; tests pass `oauthtest.ManualClock.Now` | — |

Stores that run on more than one instance must make consumption and rotation atomic. The [partial failures guide](../../docs/recover-from-partial-failures.md) explains why. Each store interface has a shared contract suite in `contracttest`.

## Resource servers and clients

| Interface or hook | Purpose |
| --- | --- |
| `TokenReader` | Verify a presented token. Use `IntrospectionTokenReader`, `JWKSTokenReader`, `CombinedTokenReader` or a server's token store. |
| `ModelLookup` | Turn verified client and user IDs into your application's types. A nil model refuses the token. |
| `ResourceServerOptions.Resolve` | Choose the resource context per request, for an API that serves more than one origin. |
| `AuthRequestStorage` | Pending sign-in state for `DirectClient` flows. It must be atomic when shared. |
| `ClientCredentialStore` | Saved client tokens for a `DirectClient`, in their `Stored` form. |
| `DiscoveryCache` | Cache issuer metadata across instances. |

## Browser sessions (`bff`)

| Interface | Purpose |
| --- | --- |
| `SessionStore`, `SharedSessionStore` | Sessions in their `StoredSession` form. Shared stores rotate atomically across instances. |
| `BoundedSessionStore` | Caps sessions per user. |
| `BackchannelLogoutStore` | Ends sessions named by an OpenID back-channel logout token. |

## Identity (`identity`, `identity/passkey`)

Password, one-time code, MFA, lockout, rate-limit and token-flow stores (`OTPStore`, `MFAStore`, `EnrollmentStore`, `LockoutStore`, `RateLimitStore`, `TokenFlowStore`), and the passkey `Store` and `ChallengeStore`. Each has an in-memory implementation for tests and a contract suite in `contracttest`.

## Optional interfaces

| Interface | Effect |
| --- | --- |
| `Usernamer` on your `User` | Introspection reports a non-empty `Username()` as `username`. |
