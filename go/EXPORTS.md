# TypeScript to Go export map

This inventory covers 888 public TypeScript exports, grouped by import path. Go names refer to the root oauth2 package unless a different package is named. Browser components use the TypeScript implementation.

Regenerate from the repository with `node go/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints.

## Client and handler methods

| TypeScript operation | Go operation |
| --- | --- |
| DirectClient.login and handleAuthorizationCallback | DirectClient.Authorize and AuthorizationRequest.Callback, or AuthorizeStored and CallbackStored |
| Verify the ID token from a code exchange | DirectClient.VerifyIDToken |
| DirectClient.logout (RP-initiated redirect) | DirectClient.EndSessionURL |
| DirectClient.refresh and revoke | DirectClient.Refresh and DirectClient.Revoke |
| DirectClient.request | DirectClient.DoResource or DoResourceWithRefresh |
| ResourceServer bearer and DPoP authentication | ResourceServer.Authenticate, or ResourceServer.Protect followed by RequestToken |
| Serialize an OAuth error or Problem Details response | Error.Write with OAuthFormat or ProblemDetailsFormat |

## `@udibo/oauth2/server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `AccessTokenFormat` | RegisteredClient.AccessTokenFormat | Available |
| `ClientCredentials` | DirectClientOptions.ClientID and ClientSecret | Available |
| `Client` | Client | Available |
| `AuthorizeAuthenticationRequest` | AuthorizationPrompt | Available |
| `AuthenticationContext` | AuthenticationContext | Available |
| `AuthenticationRequest` | AuthorizationPrompt | Available |
| `ActorClaim` | Actor | Available |
| `IntrospectionResponse` | map[string]json.RawMessage returned by DirectClient.Introspect | Available |
| `RefreshToken` | Token with RefreshCredential | Available |
| `Token` | Token | Available |
| `TokenConfirmation` | Confirmation | Available |
| `TokenResponse` | ClientToken and ClientExchange.Raw | Available |
| `User` | User | Available |
| `OAuth2Types` | Client and User interfaces with application-defined concrete models | Available |
| `Scope` | Scope | Available |
| `ScopeSyntaxError` | ErrScopeSyntax, checked with errors.Is | Available |
| `isSecretPlaceholder` | IsSecretPlaceholder | Available |
| `Secret` | Secret | Available |
| `SECRET_PLACEHOLDER` | SecretPlaceholder | Available |
| `SecretInput` | string inputs wrapped with NewSecret; generators return string | Available |
| `Authorization` | Authorization | Available |
| `authorizationFromClaims` | AuthorizationFromClaims | Available |
| `AuthorizationFailure` | AuthorizationFailure | Available |
| `AuthorizationInit` | Authorization fields | Available |
| `OrganizationContext` | OrganizationContext | Available |
| `OrganizationMatch` | OrganizationID and OrganizationSlug | Available |
| `OrganizationRequirement` | OrganizationRequirement | Available |
| `RequireConditions` | RequireConditions | Available |
| `AccessDeniedError` | Error, constructed with the corresponding OAuth error code | Available |
| `AccountSelectionRequiredError` | Error, constructed with the corresponding OAuth error code | Available |
| `AuthorizationPendingError` | Error, constructed with the corresponding OAuth error code | Available |
| `ConsentRequiredError` | Error, constructed with the corresponding OAuth error code | Available |
| `ExpiredTokenError` | Error, constructed with the corresponding OAuth error code | Available |
| `InsufficientPermissionsError` | Error, constructed with the corresponding OAuth error code | Available |
| `InsufficientScopeError` | Error, constructed with the corresponding OAuth error code | Available |
| `InteractionRequiredError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidClientError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidDpopProofError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidGrantError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidRequestError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidScopeError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidTokenError` | Error, constructed with the corresponding OAuth error code | Available |
| `InvalidTargetError` | Error, constructed with the corresponding OAuth error code | Available |
| `isLocalOAuth2Error` | !Error.IsUpstream | Available |
| `isOAuth2Error` | errors.As with *Error | Available |
| `isUpstreamOAuth2Error` | Error.IsUpstream | Available |
| `LoginRequiredError` | Error, constructed with the corresponding OAuth error code | Available |
| `OAuth2Error` | Error, NewError | Available |
| `RequestNotSupportedError` | Error, constructed with the corresponding OAuth error code | Available |
| `RequestUriNotSupportedError` | Error, constructed with the corresponding OAuth error code | Available |
| `ServerError` | Error, constructed with the corresponding OAuth error code | Available |
| `SlowDownError` | Error, constructed with the corresponding OAuth error code | Available |
| `TemporarilyUnavailableError` | Error, constructed with the corresponding OAuth error code | Available |
| `toOAuth2Error` | ProtocolError | Available |
| `UnauthorizedClientError` | Error, constructed with the corresponding OAuth error code | Available |
| `UnsupportedGrantTypeError` | Error, constructed with the corresponding OAuth error code | Available |
| `UnsupportedResponseTypeError` | Error, constructed with the corresponding OAuth error code | Available |
| `UnsupportedTokenTypeError` | Error, constructed with the corresponding OAuth error code | Available |
| `UseDpopNonceError` | Error, constructed with the corresponding OAuth error code | Available |
| `OAuth2ErrorClass` | NewError and *Error | Available |
| `OAuth2ErrorOptions` | ErrorOptions | Available |
| `OAuth2ProblemDetailsExtensions` | ErrorOptions.Extensions | Available |
| `AuthenticationOutcome` | AuthorizationApproval | Available |
| `satisfiesAuthenticationRequest` | SatisfiesAuthenticationRequest | Available |
| `TokenReader` | TokenReader | Available |
| `DPOP_SIGNING_ALGORITHMS` | DPoPSigningAlgorithms | Available |
| `MemoryDpopReplayStore` | MemoryDPoPReplayStore | Available |
| `verifyDpopProof` | DPoPVerifier.Verify | Available |
| `DpopNonceOptions` | DPoPNoncePolicy | Available |
| `DpopOptions` | DPoPVerifier and DPoPProofPolicy | Available |
| `DpopProof` | DPoPProof | Available |
| `DpopProofTarget` | DPoPProofTarget | Available |
| `DpopReplayStore` | DPoPReplayStore | Available |
| `checkRedirectUriPattern` | CheckRedirectURIPattern | Available |
| `isRedirectUriPattern` | IsRedirectURIPattern | Available |
| `matchRedirectUri` | MatchRedirectURI | Available |
| `IsPublicSuffix` | func(string) bool | Available |
| `RedirectUriPatternRule` | RedirectPatternRule | Available |
| `RedirectUriPatternViolation` | RedirectPatternViolation | Available |

## `@udibo/oauth2/server/authorization`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `EndSessionContext` | LogoutRequest and *http.Request | Available |
| `EndSessionResult` | LogoutResult | Available |
| `EndSessionFn` | EndSessionHandler | Available |
| `UncheckedServices` | ServerServices with construction-time validation | Available |
| `ServedBy` | typed grant service fields validated by NewAuthorizationServer | Available |
| `AuthorizationServerGrants` | typed grant fields and Extras on AuthorizationServerOptions | Available |
| `AuthorizationServerServices` | ServerServices | Available |
| `AuthorizationServerContext` | AuthorizationServerResolver and AuthorizationServerOptions | Available |
| `AuthorizationServerOptions` | AuthorizationServerOptions | Available |
| `RotatedOutRevocationEvent` | RefreshFamilyEvent | Available |
| `AuthorizeAuthenticationRequest` | AuthorizationPrompt | Available |
| `AuthenticateUserFn` | AuthorizationCodeGrant.Authenticate | Available |
| `HandleConsentFn` | AuthorizationCodeGrant.Consent | Available |
| `ResolvedEndpoints` | AuthorizationServer.EndpointURL | Available |
| `EndpointKey` | ServerEndpoint | Available |
| `BUILT_IN_GRANT_TYPES` | BuiltInGrantTypes | Available |
| `isGrantType` | ParseGrantType | Available |
| `ENDPOINT_PATHS` | ServerEndpoints and string(ServerEndpoint) | Available |
| `ENDPOINT_METHODS` | ServerEndpoint.Methods | Available |
| `AuthorizationServerConstructor` | NewAuthorizationServer and AuthorizationServerResolver | Available |
| `AuthorizationServer` | AuthorizationServer and NewKeyedAuthorizationServer | Available |
| `localAuthServerFetch` | oauthtest.Server.HTTPClient or net/http/httptest with AuthorizationServer | Available |
| `AuthenticatedClient` | AuthenticatedClient | Available |
| `authenticateRequestClient` | AuthenticateClient | Available |
| `ClientAuthenticationMethod` | ClientAuthMethod | Available |
| `acceptScope` | ResolveGrantScope | Available |
| `bindingExtensions` | GrantRequest.Confirmation | Available |
| `capAtFamilyExpiry` | TokenGenerationOptions.FamilyExpiresAt (before signing) | Available |
| `generateToken` | ServerServices.GenerateToken | Available |
| `GenerateTokenRequest` | AccessTokenRequest and TokenGenerationOptions | Available |
| `Grant` | ServerGrant and GrantResponseOptions | Available |
| `GrantOptions` | GrantSettings and ServerServices.Clock | Available |
| `GrantServiceRequirements` | typed ServerServices store slices and GrantResponseOptions.ValidateServices | Available |
| `grantServiceRequirements` | NewAuthorizationServer and GrantResponseOptions.ValidateServices | Available |
| `GrantServices` | ServerServices | Available |
| `GrantSettings` | GrantSettings | Available |
| `grantSettings` | zero-value GrantSettings and the resolved server clock | Available |
| `parseScope` | ParseScope | Available |
| `saveIssuedToken` | TokenStore.Save (atomic access and refresh pair) | Available |
| `TokenRequest` | GrantRequest.Request and Form | Available |
| `TokenRequestBinding` | GrantRequest.Confirmation | Available |
| `AuthorizationCodeGrant` | AuthorizationCodeGrant (PKCE required by default and always for public clients. PKCEOptional permits omission only for authenticated confidential clients using openid scope and a nonce verified in the signed ID token) | Available |
| `AuthorizationCodeGrantOptions` | AuthorizationCodeGrant hooks; confidential clients must authenticate at the token endpoint | Available |
| `AuthorizationCodeGrantServices` | ServerServices and AuthorizationCodeStore | Available |
| `CodeReuseEvent` | CodeReuseEvent | Available |
| `GenerateAuthorizationCodeOptions` | AuthorizationCode passed to AuthorizationServer.GenerateAuthorizationCode | Available |
| `ClientCredentialsGrant` | ClientCredentialsGrant | Available |
| `ClientCredentialsGrantOptions` | ClientCredentialsGrant.ResourcePolicy | Available |
| `ClientCredentialsGrantServices` | ServerServices | Available |
| `checkClientTokenSizes` | CheckClientTokenSizes | Available |
| `CheckClientTokenSizesOptions` | TokenSizeOptions | Available |
| `ClientTokenSizes` | ClientTokenSizes | Available |
| `jwtTokenGenerator` | NewJWTTokenGenerator | Available |
| `JwtTokenGeneratorOptions` | JWTTokenGeneratorOptions | Available |
| `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | DefaultMaxAccessTokenBytes | Available |
| `DEFAULT_MAX_ID_TOKEN_BYTES` | DefaultMaxIDTokenBytes | Available |
| `exportSigningKeyJwk` | json.Marshal on the private jose.JSONWebKey | Available |
| `GenerateSigningKeyOptions` | algorithm argument to GenerateSigningKey | Available |
| `generateSigningKey` | GenerateSigningKey | Available |
| `importSigningKeyJwk` | ImportSigningKey | Available |
| `RotatingSigningKeyProvider` | NewRotatingSigningKeys | Available |
| `RotatingSigningKeyProviderOptions` | current and previous arguments to NewRotatingSigningKeys | Available |
| `SIGNING_ALGORITHMS` | SigningAlgorithms | Available |
| `SigningAlgorithm` | JOSE algorithm string | Available |
| `SigningKey` | jose.JSONWebKey | Available |
| `SigningKeyProvider` | SigningKeyProvider and NewKeyedAuthorizationServer | Available |
| `signJwt` | SigningKeys.SignJWT | Available |
| `StaticSigningKeyProvider` | NewSigningKeys | Available |
| `JwtAccessTokenClient` | RegisteredClient.AccessTokenFormat and AccessTokenAlgorithm | Available |
| `TokenSize` | TokenSize | Available |
| `verifyJwt` | VerifyJWT | Available |
| `VerifyJwtOptions` | JWTVerificationOptions; AuthorizationServer end-session handler for expired logout hints | Available |
| `RefreshTokenGrant` | RefreshTokenGrant | Available |
| `RefreshTokenGrantOptions` | RefreshTokenGrant | Available |
| `RefreshTokenGrantServices` | ServerServices and RefreshTokenStore | Available |
| `TokenReuseEvent` | RefreshFamilyEvent | Available |
| `PasswordGrant` | PasswordGrant | Available |
| `PasswordGrantOptions` | PasswordGrant | Available |
| `PasswordGrantServices` | ServerServices and PasswordGrant.Authenticate | Available |
| `DeviceAuthorizationGrant` | DeviceCodeGrant | Available |
| `DeviceAuthorizationGrantOptions` | DeviceCodeGrant | Available |
| `DeviceAuthorizationGrantServices` | ServerServices and DeviceAuthorizationStore | Available |
| `TokenExchangeGrant` | TokenExchangeGrant | Available |
| `TokenExchangeContext` | TokenExchangeContext | Available |
| `TokenExchangeEvent` | TokenExchangeEvent | Available |
| `TokenExchangeGrantOptions` | TokenExchangeGrant and ServerServices.ResourcePolicy | Available |
| `TokenExchangeGrantServices` | ServerServices | Available |
| `AccessTokenExtensions` | AccessTokenRequest.Actor and Confirmation | Available |
| `AccessTokenRequest` | AccessTokenRequest | Available |
| `AuthorizationCodeTokenStore` | AuthorizationCodeTokenStore | Available |
| `CodeExchange` | CodeExchange, SettleCodeExchange | Available |
| `defaultTokenPolicy` | NewDefaultTokenPolicy | Available |
| `DefaultTokenPolicyOptions` | TokenPolicyOptions | Available |
| `DeviceCodeTokenStore` | DeviceCodeTokenStore | Available |
| `opaqueTokenGenerator` | OpaqueTokenGenerator | Available |
| `RefreshTokenRequest` | GrantSubject | Available |
| `RefreshTokenStore` | RefreshTokenStore | Available |
| `ResourcePolicy` | ResourcePolicy | Available |
| `ResourcePolicyContext` | grant type argument of ResourcePolicy | Available |
| `ScopeDecision` | ScopeDecision | Available |
| `TokenGenerator` | TokenGenerator | Available |
| `TokenPolicy` | TokenPolicy | Available |
| `TokenStore` | TokenStore | Available |
| `TokenTypeHint` | TokenHint | Available |
| `ClientService` | ServerClients and RegisteredClient.Owner | Available |
| `AuthorizationCodeServiceDefaults` | AuthorizationCodeIssuer | Available |
| `authorizationCodeServiceDefaults` | NewAuthorizationCodeIssuer | Available |
| `AuthorizationCodeServiceDefaultsOptions` | clock and lifetime passed to NewAuthorizationCodeIssuer | Available |
| `AuthorizationCodeService` | AuthorizationCodeStore and AuthorizationCodeGrant.IssueCode | Available |
| `DeviceAuthorizationKey` | DeviceKey | Available |
| `DeviceAuthorizationService` | DeviceAuthorizationStore and DeviceCodeGrant | Available |
| `deviceAuthorizationKey` | ByDeviceCode, ByUserCode | Available |
| `UserService` | UserService | Available |
| `AuthorizationCode` | AuthorizationCode | Available |
| `AuthorizeParameters` | url.Values on the authorization request | Available |
| `AuthenticationRequest` | AuthorizationPrompt | Available |
| `AuthenticationOutcome` | AuthorizationApproval | Available |
| `satisfiesAuthenticationRequest` | SatisfiesAuthenticationRequest | Available |
| `DeviceAuthorization` | DeviceAuthorization | Available |
| `AuthorizationServerMetadata` | map[string]json.RawMessage returned by DirectClient.Discover | Available |
| `DeviceAuthorizationResponse` | DeviceAuthorizationResponse | Available |
| `ErrorResponse` | Error.Write with OAuthFormat | Available |
| `OAuth2ErrorCode` | ErrorOptions.Code and Error.Code | Available |
| `challengeMethods` | ChallengeMethods (S256 built in) | Available |
| `CODE_VERIFIER_MAX_LENGTH` | MaxVerifierLength | Available |
| `CODE_VERIFIER_MIN_LENGTH` | MinVerifierLength | Available |
| `CODE_VERIFIER_PATTERN` | ValidVerifier (includes length validation) | Available |
| `generateCodeChallenge` | S256Challenge (S256) | Available |
| `generateCodeVerifier` | NewVerifier | Available |
| `generateState` | NewVerifier | Available |
| `getChallengeMethod` | ChallengeMethods.Lookup | Available |
| `validateCodeChallenge` | ValidCodeChallenge | Available |
| `validateCodeVerifier` | ValidVerifier | Available |
| `verifyCodeChallenge` | VerifyCodeChallenge | Available |
| `ChallengeMethod` | ChallengeMethod | Available |
| `ChallengeMethods` | ChallengeMethods | Available |
| `encodeBasicAuth` | BasicAuth | Available |
| `parseBasicAuth` | ParseBasicAuth | Available |
| `tryParseBasicAuth` | ParseBasicAuth | Available |
| `BasicAuth` | name, password and validity returned by ParseBasicAuth | Available |
| `checkRedirectUriPattern` | CheckRedirectURIPattern | Available |
| `isRedirectUriPattern` | IsRedirectURIPattern | Available |
| `matchRedirectUri` | MatchRedirectURI | Available |
| `IsPublicSuffix` | func(string) bool | Available |
| `RedirectUriPatternRule` | RedirectPatternRule | Available |
| `RedirectUriPatternViolation` | RedirectPatternViolation | Available |

## `@udibo/oauth2/server/resource`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `BEARER_TOKEN` | ParseBearerHeader | Available |
| `DPOP_TOKEN` | ParseDPoPHeader | Available |
| `ResourceServerServices` | ResourceContext.Tokens | Available |
| `ResourceServerContext` | ResourceContext | Available |
| `ResourceServerOptions` | ResourceServerOptions | Available |
| `AuthenticatedContext` | Token and RequestToken | Available |
| `ResourceServerConstructor` | NewResourceServer | Available |
| `ResourceServer` | ResourceServer.Authenticate and ResourceServer.Protect | Available |
| `CombinedTokenReader` | CombinedTokenReader | Available |
| `CombinedTokenReaderOptions` | CombinedTokenReaderOptions | Available |
| `IntrospectionTokenReader` | IntrospectionTokenReader | Available |
| `IntrospectionTokenReaderOptions` | IntrospectionTokenReader, ClaimProjection and DirectClientOptions | Available |
| `JwksTokenReader` | JWKSTokenReader | Available |
| `JwksTokenReaderOptions` | JWKSOptions | Available |
| `JwtAccessTokenClaims` | Token.Claims (map[string]json.RawMessage) | Available |

## `@udibo/oauth2/server/public-suffix`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `isPublicSuffix` | IsPublicSuffix | Available |
| `publicSuffixListInfo` | PublicSuffixListInfo | Available |

## `@udibo/oauth2/client`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `BaseLoginOptions` | returnTo argument to bff.Client.LoginURL | Available |
| `BaseOptions` | HTTPClient field on DirectClientOptions and bff.ClientOptions | Available |
| `LoginRedirect` | URL returned by bff.Client.LoginURL or ClientSession.Authorize | Available |
| `LogoutOptions` | returnTo argument to bff.Client.Logout | Available |
| `LogoutRedirect` | URL returned by bff.Client.Logout or DirectClient.EndSessionURL | Available |
| `OAuth2Client` | ApplicationClient implemented by DirectApplicationClient and bff.Client | Available |
| `SessionState` | ClientSessionState and bff.SessionState | Available |
| `SIGNED_OUT` | zero bff.SessionState | Available |
| `UserInfoClaims` | map[string]json.RawMessage | Available |
| `BffClient` | bff.Client | Available |
| `BffClientOptions` | bff.ClientOptions | Available |
| `BffEndpoints` | bff.Paths and ClientOptions.Origin | Available |
| `AuthorizationCallbackResult` | ClientExchange from DirectClient.CallbackStoredResult | Available |
| `AuthorizationRedirect` | AuthorizationRequest.URL and State | Available |
| `AuthorizedRequest` | *http.Request | Available |
| `AuthorizationServerEndpoints` | endpoint fields of DirectClientOptions | Available |
| `DeviceAuthorizationOptions` | Scope argument to DirectClient.StartDeviceAuthorization | Available |
| `DirectClient` | DirectClient and its per-user ClientSession | Available |
| `DirectClientOptions` | DirectClientOptions and ClientSession.ApplicationClient | Available |
| `ExchangeOptions` | storage, browser binding and redirect parameters to DirectClient.CallbackStoredResult | Available |
| `RefreshExchangeOptions` | RefreshExchangeOptions with DirectClient.RefreshWithOptions | Available |
| `ExchangeResult` | ClientExchange | Available |
| `IntrospectionResult` | map[string]json.RawMessage from DirectClient.Introspect | Available |
| `LoginOptions` | LoginOptions and StoredAuthorizationOptions | Available |
| `LogoutTokenSubject` | LogoutSubject | Available |
| `PollDeviceTokenOptions` | PollDeviceTokenOptions | Available |
| `PrivateNetworkRefusedError` | ErrPrivateNetworkRefused (errors.Is) | Available |
| `VerifyIssuerOptions` | trusted origin argument to DirectClient.VerifyAuthorizationResponseIssuer | Available |
| `createDpopProof` | DPoPKey.Proof | Available |
| `DpopKey` | DPoPKey | Available |
| `DpopProofClaims` | method, target, access and nonce passed to DPoPKey.Proof | Available |
| `generateDpopKey` | NewDPoPKey | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | DefaultDiscoveryCacheMaxEntries | Available |
| `DEFAULT_DISCOVERY_TTL_MS` | DefaultDiscoveryTTL | Available |
| `DiscoveryCache` | DiscoveryCache | Available |
| `DiscoveryCacheEntry` | DiscoveryEntry | Available |
| `MemoryDiscoveryCache` | MemoryDiscoveryCache | Available |
| `MemoryDiscoveryCacheOptions` | NewMemoryDiscoveryCache, DefaultDiscoveryTTL, DefaultDiscoveryCacheMaxEntries and DiscoveryNeverExpires | Available |
| `AuthenticatedEvent` | ClientAuthenticated and ClientEvent.Tokens | Available |
| `ErrorEvent` | ClientFailed and ClientEvent.Err | Available |
| `LoggedOutEvent` | ClientLoggedOut and ClientEvent.Reason | Available |
| `OAuth2ClientEvent` | ClientEvent | Available |
| `OAuth2ClientEventListener` | ClientSession.Subscribe callback | Available |
| `TokenRefreshedEvent` | ClientTokenRefreshed and ClientEvent.Tokens | Available |
| `AuthRequestRecord` | AuthRequestRecord | Available |
| `AuthRequestStorage` | AuthRequestStorage | Available |
| `MemoryAuthRequestStorage` | MemoryAuthRequestStorage | Available |
| `MemoryAuthRequestStorageOptions` | NewMemoryAuthRequestStorage parameters | Available |
| `MemoryRefreshTokenStorage` | MemoryClientCredentialStore | Available |
| `MemoryTokenStorage` | MemoryClientCredentialStore | Available |
| `RefreshTokenStorage` | ClientCredentialStore and ClientCredentialLease | Available |
| `restoreAuthRequestRecord` | StoredAuthRequestRecord.Restore | Available |
| `restoreTokenBundle` | StoredClientToken.Restore | Available |
| `StoredAuthRequestRecord` | StoredAuthRequestRecord | Available |
| `storedAuthRequestRecord` | AuthRequestRecord.Stored | Available |
| `StoredTokenBundle` | StoredClientToken | Available |
| `storedTokenBundle` | ClientToken.Stored | Available |
| `TokenBundle` | ClientToken and ClientEvent.Tokens | Available |
| `TokenStorage` | ClientCredentialStore and ClientCredentialLease | Available |
| `isSecretPlaceholder` | IsSecretPlaceholder | Available |
| `Secret` | Secret | Available |
| `SECRET_PLACEHOLDER` | SecretPlaceholder | Available |
| `SecretInput` | string inputs wrapped with NewSecret; generators return string | Available |
| `checkPermissions` | CheckPermissions | Available |
| `CheckPermissionsOptions` | PermissionCheck | Available |
| `CheckPermissionsResult` | PermissionCheckResult | Available |
| `CheckResource` | CheckResource | Available |
| `Authorization` | Authorization | Available |
| `authorizationFromClaims` | AuthorizationFromClaims | Available |
| `OrganizationContext` | OrganizationContext | Available |
| `OrganizationMatch` | OrganizationID and OrganizationSlug | Available |
| `OrganizationRequirement` | OrganizationRequirement | Available |
| `isLocalOAuth2Error` | !Error.IsUpstream | Available |
| `isOAuth2Error` | errors.As with *Error | Available |
| `isUpstreamOAuth2Error` | Error.IsUpstream | Available |
| `OAuth2Error` | Error, NewError | Available |
| `IndexedDBRefreshTokenStorage` | Browser API | TypeScript |
| `IndexedDBRefreshTokenStorageOptions` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorage` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorageOptions` | Browser API | TypeScript |

## `@udibo/oauth2/identity`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `DEFAULT_PBKDF2_ITERATIONS` | identity.DefaultPasswordIterations | Available |
| `generateSalt` | identity.NewPasswordSalt | Available |
| `hashPassword` | oauthcrypto.PasswordHash (raw digest) | Available |
| `LEGACY_PBKDF2_ITERATIONS` | identity.LegacyPasswordIterations | Available |
| `PasswordCredential` | identity.PasswordCredential | Available |
| `PasswordHasher` | identity.PasswordHasher | Available |
| `PasswordHashParams` | identity.PasswordParams | Available |
| `PasswordIdentityService` | identity.PBKDF2PasswordHasher | Available |
| `PasswordIdentityServiceOptions` | identity.PBKDF2PasswordHasher fields | Available |
| `PBKDF2_SHA256` | identity.PBKDF2SHA256 | Available |
| `verifyPassword` | identity.PBKDF2PasswordHasher.Verify with credential parameters | Available |
| `classifyIdentifier` | identity.ClassifyIdentifier | Available |
| `createIdentifierResolver` | identity.IdentifierLookups.Resolve | Available |
| `IdentifierKind` | identity.IdentifierKind | Available |
| `IdentifierLookups` | identity.IdentifierLookups | Available |
| `CreatedToken` | identity.CreatedToken | Available |
| `CreateTokenOptions` | identity.TokenOptions | Available |
| `MemoryTokenFlowStore` | identity.MemoryTokenFlowStore | Available |
| `ResolvedToken` | identity.TokenFlowRecord | Available |
| `TokenFlowRecord` | identity.TokenFlowRecord | Available |
| `TokenFlowService` | identity.TokenFlow | Available |
| `TokenFlowServiceOptions` | identity.TokenFlow | Available |
| `TokenFlowStore` | identity.TokenFlowStore | Available |
| `TokenPurpose` | identity.Purpose* constants | Available |
| `TokenStatus` | identity.TokenStatus | Available |
| `buildResetUrl` | identity.TokenURL with /reset-password | Available |
| `buildSignInUrl` | identity.TokenURL with /signin-link | Available |
| `buildTokenUrl` | identity.TokenURL | Available |
| `buildUnlockUrl` | identity.TokenURL with /unlock-account | Available |
| `buildVerificationUrl` | identity.TokenURL with /verify-email | Available |
| `CodeDeliveryHook` | identity.MailOptions.DeliverCode | Available |
| `CodeDeliveryMessage` | identity.CodeDeliveryMessage | Available |
| `DeliveryHook` | identity.MailOptions.Deliver | Available |
| `DeliveryHooks` | identity.MailOptions.Deliver and DeliverCode | Available |
| `DeliveryMessage` | identity.DeliveryMessage | Available |
| `createSignInLinkBinding` | identity.NewSignInLinkBinding | Available |
| `SIGN_IN_LINK_BINDING_PARAM` | identity.SignInLinkBindingParam | Available |
| `SignInLinkBinding` | identity.SignInLinkBinding | Available |
| `verifySignInLinkBinding` | identity.VerifySignInLinkBinding | Available |
| `isRecentlyAuthenticated` | identity.RecentlyAuthenticated | Available |
| `ListableSessionService` | identity.ListableSessions | Available |
| `RevocableSessionService` | identity.RevocableSessions | Available |
| `SessionSummary` | identity.SessionSummary | Available |
| `supportsSessionListing` | Go type assertion to identity.ListableSessions | Available |
| `ConsumeSignInLinkOptions` | identity.ConsumeSignInLinkOptions | Available |
| `ConsumeSignInLinkResult` | identity.LinkResult | Available |
| `IdentityRateLimiters` | identity.ServiceOptions.SignInLimiter and the five identity.MailOptions limiters | Available |
| `IdentityService` | identity.Service | Available |
| `IdentityServiceOptions` | identity.ServiceOptions and identity.MailOptions | Available |
| `IdentityUser` | User | Available |
| `IdentityUserStore` | identity.UserStore and identity.ImportedCredentials | Available |
| `ReplaceCredentialBinding` | imported argument of identity.UserStore.ReplaceCredential | Available |
| `UnlockAccountResult` | identity.LinkResult | Available |
| `VerifyEmailInput` | identity.Service.VerifyEmail arguments | Available |
| `VerifyEmailResult` | identity.VerifyEmailResult | Available |
| `VerifySignInCodeResult` | user ID returned by identity.Service.VerifySignInCode | Available |
| `EmailOtpService` | identity.EmailOTP | Available |
| `EmailOtpServiceOptions` | identity.EmailOTPOptions | Available |
| `MemoryOtpStore` | identity.MemoryOTPStore | Available |
| `OtpRecord` | identity.OTPRecord | Available |
| `OtpStore` | identity.OTPStore | Available |
| `RequestedOtp` | identity.IssuedOTP | Available |
| `RequestOtpOptions` | arguments to identity.EmailOTP.Request and RequestForSubject | Available |
| `VerifyOtpOptions` | arguments to identity.EmailOTP.Verify and VerifyForSubject | Available |
| `VerifyOtpResult` | identity.OTPStatus | Available |
| `DefaultAccountLockout` | identity.DefaultAccountLockout | Available |
| `AccountLockout` | identity.AccountLockout | Available |
| `AccountLockoutOptions` | identity.DefaultAccountLockout | Available |
| `LockoutFailureResult` | identity.LockoutStatus | Available |
| `LockoutRecord` | identity.LockoutRecord | Available |
| `LockoutStatus` | identity.LockoutStatus | Available |
| `LockoutStore` | identity.LockoutStore | Available |
| `MemoryLockoutStore` | identity.MemoryLockoutStore | Available |
| `MemoryLockoutStoreOptions` | identity.MemoryLockoutOptions | Available |
| `IdentityEvent` | identity.IdentityEvent, identity.MFAEvent and passkey.Event | Available |
| `IdentityEventHook` | identity.IdentityEventHook and the service-specific OnEvent hooks | Available |
| `SignInCodeFailureReason` | identity.FailureReason | Available |
| `SignInFailureReason` | identity.FailureReason | Available |
| `IdentityError` | identity.AccountError | Available |
| `IdentityErrorCode` | identity.AccountError.Code | Available |
| `IdentityErrorOptions` | identity.AccountError fields and Unwrap | Available |
| `IdentityErrorStatus` | HTTP status returned by identity.AccountError.HTTPStatus | Available |
| `identityErrorStatus` | identity.AccountError.HTTPStatus | Available |
| `isIdentityError` | errors.As with *identity.AccountError | Available |
| `MemoryRateLimitStore` | identity.MemoryRateLimitStore | Available |
| `DefaultRateLimiter` | identity.DefaultRateLimiter | Available |
| `RateLimiter` | identity.RateLimiter | Available |
| `RateLimiterOptions` | identity.DefaultRateLimiter | Available |
| `RateLimitResult` | identity.RateLimitResult | Available |
| `RateLimitStore` | identity.RateLimitStore | Available |
| `CaptchaOutcome` | identity.CaptchaOutcome | Available |
| `CaptchaProvider` | identity.CaptchaProvider | Available |
| `CaptchaVerifyContext` | identity.CaptchaContext | Available |
| `CaptchaVerifyResult` | identity.CaptchaResult | Available |
| `verifyCaptcha` | identity.VerifyCaptcha | Available |
| `VerifyCaptchaOptions` | identity.CaptchaOptions | Available |
| `assertPasswordPolicy` | identity.PasswordPolicy.Require | Available |
| `checkPasswordPolicy` | identity.PasswordPolicy.Check | Available |
| `PasswordPolicy` | identity.PasswordPolicy | Available |
| `PasswordPolicyResult` | issue strings returned by identity.PasswordPolicy.Check | Available |
| `BreachedPasswordOptions` | identity.BreachedPasswordOptions | Available |
| `breachedPasswordValidator` | identity.NewBreachedPasswordValidator | Available |

## `@udibo/oauth2/identity/external`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ExternalAuthError` | external.Error | Available |
| `ExternalAuthErrorCode` | external.ErrorCode | Available |
| `isExternalAuthError` | errors.As with *external.Error | Available |
| `ExternalAuthorizationUrlInput` | external.AuthorizationInput | Available |
| `ExternalAuthTransient` | external.Transient | Available |
| `ExternalConnection` | Pending | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `ExternalConnectionProvider` | Pending | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `ExternalProfile` | external.Profile | Available |
| `ExternalProfileInput` | external.ProfileInput | Available |
| `ExternalProvider` | external.Provider | Available |
| `ExternalTokens` | Pending | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `restoreExternalAuthTransient` | identity/external.StoredTransient.Restore | Available |
| `StoredExternalAuthTransient` | identity/external.StoredTransient | Available |
| `storedExternalAuthTransient` | identity/external.Transient.Stored | Available |
| `DEFAULT_MAX_TRANSIENT_AGE_MS` | external.DefaultMaxTransientAge | Available |
| `ExternalAuthFinishInput` | external.Flow.Finish arguments | Available |
| `ExternalAuthFlow` | external.Flow | Available |
| `ExternalAuthFlowOptions` | external.Options | Available |
| `ExternalAuthStartInput` | external.StartOptions | Available |
| `ExternalAuthStartResult` | external.StartResult | Available |
| `oidcProvider` | external.NewOIDCProvider | Available |
| `OidcProviderOptions` | external.OIDCOptions | Available |
| `AzpPolicy` | external.OIDCOptions.AllowCrossClientIdentity | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | DefaultDiscoveryCacheMaxEntries | Available |
| `DEFAULT_DISCOVERY_TTL_MS` | DefaultDiscoveryTTL | Available |
| `DiscoveryCache` | DiscoveryCache | Available |
| `DiscoveryCacheEntry` | DiscoveryEntry | Available |
| `MemoryDiscoveryCache` | MemoryDiscoveryCache | Available |
| `MemoryDiscoveryCacheOptions` | NewMemoryDiscoveryCache, DefaultDiscoveryTTL, DefaultDiscoveryCacheMaxEntries and DiscoveryNeverExpires | Available |
| `googleProvider` | external.NewGoogleProvider | Available |
| `GoogleProviderOptions` | external.GoogleOptions | Available |
| `githubProvider` | external.NewGitHubProvider | Available |
| `GithubProviderOptions` | external.GitHubOptions | Available |
| `OAuth2ProfileMapper` | external.ProfileMapper | Available |
| `OAuth2ProfileMapping` | external.Profile | Available |
| `oauth2Provider` | external.NewOAuth2Provider | Available |
| `OAuth2ProviderOptions` | external.OAuth2Options | Available |
| `OAuth2TokenResult` | external.TokenResult | Available |
| `discordProvider` | external.NewDiscordProvider | Available |
| `DiscordProviderOptions` | external.DiscordOptions | Available |
| `microsoftProvider` | external.NewMicrosoftProvider | Available |
| `MicrosoftProviderOptions` | external.MicrosoftOptions | Available |
| `appleProvider` | external.NewAppleProvider | Available |
| `AppleProviderOptions` | external.AppleOptions | Available |
| `APPLE_AUDIENCE` | external.AppleAudience | Available |
| `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | external.MaxAppleClientSecretLifetime | Available |
| `AppleClientSecretFactory` | external.AppleClientSecretFactory | Available |
| `AppleClientSecretOptions` | external.AppleClientSecretOptions | Available |
| `createAppleClientSecretFactory` | external.NewAppleClientSecretFactory | Available |
| `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | external.DefaultAppleClientSecretLifetime | Available |
| `generateAppleClientSecret` | external.GenerateAppleClientSecret | Available |

## `@udibo/oauth2/identity/mfa`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `buildOtpauthUri` | identity.TOTP.ProvisioningURI | Available |
| `decodeTotpSecret` | identity.DecodeTOTPSecret | Available |
| `GeneratedTotpSecret` | identity.NewTOTPSecret and identity.DecodeTOTPSecret | Available |
| `generateTotpCode` | identity.TOTP.Code | Available |
| `GenerateTotpCodeOptions` | identity.TOTP and arguments to Code | Available |
| `generateTotpSecret` | identity.NewTOTPSecret | Available |
| `OtpauthUriOptions` | arguments to identity.TOTP.ProvisioningURI | Available |
| `TotpAlgorithm` | identity.TOTP.Algorithm | Available |
| `TotpVerification` | step and match results from identity.TOTP.Match | Available |
| `verifyTotpCode` | identity.TOTP.Match | Available |
| `VerifyTotpCodeOptions` | identity.TOTP and arguments to Match | Available |
| `GeneratedRecoveryCodes` | []identity.RecoveryCode | Available |
| `generateRecoveryCodes` | identity.NewRecoveryCodes | Available |
| `GenerateRecoveryCodesOptions` | count argument to identity.NewRecoveryCodes | Available |
| `hashRecoveryCode` | identity.RecoveryHash | Available |
| `normalizeRecoveryCode` | identity.NormalizeRecoveryCode | Available |
| `RECOVERY_CODE_LENGTH` | identity.RecoveryCodeLength | Available |
| `RecoveryCodeVerification` | index and match results from identity.MatchRecoveryCode | Available |
| `verifyRecoveryCode` | identity.MatchRecoveryCode | Available |
| `VerifyRecoveryCodeOptions` | arguments to identity.MatchRecoveryCode | Available |
| `MemoryMfaStore` | identity.MemoryMFAStore | Available |
| `MfaEnrollmentConfirmation` | identity.MFAConfirmation | Available |
| `MfaEnrollmentStart` | identity.MFAEnrollment | Available |
| `MfaEnrollmentStatus` | identity.MFAStatus | Available |
| `MfaService` | identity.MFAService | Available |
| `MfaServiceOptions` | identity.MFAOptions | Available |
| `MfaStore` | identity.MFAStore | Available |
| `MfaTotpOptions` | identity.TOTP and MFAOptions.Window | Available |
| `MfaTotpRecord` | identity.TOTPRecord | Available |
| `MfaVerification` | identity.MFAVerification | Available |
| `MfaVerifyFailureReason` | identity.MFAVerification.Reason | Available |
| `MfaVerifyOptions` | identity.MFAMethod | Available |
| `StartEnrollmentOptions` | issuer and account arguments to MFAService.StartEnrollment | Available |

## `@udibo/oauth2/identity/passkeys`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `DEFAULT_PASSKEY_ALGORITHMS` | passkey.DefaultAlgorithms | Available |
| `FinishPasskeyAuthenticationOptions` | passkey.Service.FinishAuthenticationWithKey arguments | Available |
| `FinishPasskeyRegistrationOptions` | passkey.Service.FinishRegistration arguments | Available |
| `MemoryPasskeyChallengeStore` | identity/passkey.MemoryStore | Available |
| `MemoryPasskeyStore` | identity/passkey.MemoryStore | Available |
| `Passkey` | identity/passkey.Credential | Available |
| `PASSKEY_AMR` | passkey.AMR | Available |
| `PasskeyAddResult` | identity/passkey.AddResult | Available |
| `PasskeyAlgorithm` | passkey.Algorithm | Available |
| `PasskeyAuthenticationOptions` | passkey.Ceremony.Options | Available |
| `PasskeyAuthenticationResponse` | raw JSON passed to passkey.Service.FinishAuthentication | Available |
| `PasskeyCeremony` | passkey.Ceremony | Available |
| `PasskeyChallenge` | identity/passkey.Challenge | Available |
| `PasskeyChallengeStore` | identity/passkey.ChallengeStore | Available |
| `PasskeyRegistration` | passkey.Verification and error | Available |
| `PasskeyRegistrationFailureReason` | passkey.ErrExpired, ErrInvalid, ErrDuplicate and ErrLimit | Available |
| `PasskeyRegistrationOptions` | passkey.Ceremony.Options | Available |
| `PasskeyRegistrationResponse` | passkey.RegistrationResponse | Available |
| `PasskeyRelyingParty` | passkey.Options RPID, Name and Origins | Available |
| `PasskeyService` | passkey.Service | Available |
| `PasskeyServiceOptions` | passkey.Options | Available |
| `PasskeyStore` | identity/passkey.Store | Available |
| `PasskeyUse` | identity/passkey.Use | Available |
| `PasskeyUser` | passkey.User | Available |
| `PasskeyUserVerification` | passkey.UserVerification | Available |
| `PasskeyVerification` | passkey.Verification and error | Available |
| `PasskeyVerifyFailureReason` | passkey.ErrExpired, ErrUnknown, ErrInvalid, ErrSignCount and ErrReplay | Available |
| `StartPasskeyAuthenticationOptions` | passkey.Service.BeginAuthentication arguments | Available |
| `StartPasskeyRegistrationOptions` | passkey.Service.BeginRegistration arguments | Available |

## `@udibo/oauth2/identity/migration`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `LegacyPasswordVerifier` | identity.LegacyPasswordVerifier | Available |
| `PasswordNotCheckedError` | identity.ErrPasswordNotChecked | Available |
| `findLegacyVerifier` | identity.FindLegacyVerifier | Available |
| `verifyLegacyPassword` | identity.VerifyLegacyPassword | Available |
| `PhcHash` | identity.PHCHash | Available |
| `parsePhc` | identity.ParsePHC | Available |
| `Pbkdf2VerifierOptions` | identity.PBKDF2Verifier.Name | Available |
| `pbkdf2Verifier` | identity.PBKDF2Verifier | Available |

## `@udibo/oauth2/hono/resource-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `HonoResourceServerConstructor` | NewResourceServer | Available |
| `HonoResourceServer` | ResourceServer.Protect (net/http) | Available |
| `HonoResourceServerVariables` | RequestToken on the request context | Available |
| `OAUTH2_CONTEXT_KEY` | RequestToken (private Go context key) | Available |

## `@udibo/oauth2/hono/authorization-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `HonoAuthenticateUserFn` | AuthorizationCodeGrant.Authenticate | Available |
| `HonoHandleConsentFn` | AuthorizationCodeGrant.Consent | Available |
| `HonoRoutesOptions` | AuthorizationCodeGrant.Authenticate and Consent | Available |
| `HonoAuthorizeHandlerOptions` | AuthorizationCodeGrant | Available |
| `HonoAuthorizationServerConstructor` | NewAuthorizationServer | Available |
| `HonoAuthorizationServer` | AuthorizationServer.ServeHTTP | Available |

## `@udibo/oauth2/hono/bff`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `BackchannelLogoutSubject` | LogoutSubject | Available |
| `BffCallbackError` | bff.CallbackError | Available |
| `HonoBff` | bff.Handler | Available |
| `HonoBffBackchannelOptions` | bff.BackchannelLogoutOptions | Available |
| `HonoBffCookieOptions` | bff.BrowserCookieOptions and bff.Options | Available |
| `HonoBffCsrfOptions` | bff.CSRFOptions with origin checks | Available |
| `HonoBffOptions` | bff.Options and host-specific net/http routing | Available |
| `HonoBffPaths` | bff.Paths | Available |
| `HonoBffResourceServer` | bff.Handler.Protect with ResourceServerOptions | Available |
| `SessionCookieTooLargeError` | bff.SessionCookieTooLargeError | Available |
| `AuthRequestCookieOptions` | bff.BrowserCookieOptions and bff.Options | Available |
| `AuthRequestStorageFactory` | bff.Options.ResolveAuthRequests | Available |
| `EncryptedCookieAuthRequestStorage` | bff.EncryptedCookieOptions and bff.CookieKeys | Available |
| `EncryptedCookieAuthRequestStorageOptions` | bff.EncryptedCookieOptions | Available |
| `MemoryAuthRequestStorageFactory` | bff.Options.AuthRequests with oauth2.NewMemoryAuthRequestStorage | Available |
| `DEFAULT_PROXY_FORWARD_HEADERS` | bff.DefaultProxyForwardHeaders | Available |
| `HonoBffProxyOptions` | bff.ProxyOptions and Options.ProxyBase | Available |
| `BackchannelLogoutStore` | bff.BackchannelLogoutStore | Available |
| `BoundedSessionStore` | bff.BoundedSessionStore | Available |
| `DEFAULT_SESSION_MAX_AGE_MS` | bff.DefaultSessionMaxAge | Available |
| `EncryptedCookieSessionStore` | bff.EncryptedCookieOptions and bff.CookieKeys | Available |
| `EncryptedCookieSessionStoreOptions` | bff.EncryptedCookieOptions and Options.SessionCookieMaxAge | Available |
| `matchesLogout` | bff.LogoutBinding.Matches | Available |
| `MemorySessionStore` | bff.MemorySessionStore | Available |
| `MemorySessionStoreOptions` | clock and maximum age passed to bff.NewMemorySessionStore | Available |
| `RefreshLease` | bff.SessionLease | Available |
| `RefreshLockStore` | bff.SessionStore.WithRefreshLock | Available |
| `restoreSessionData` | bff.StoredSession.Restore | Available |
| `SessionData` | bff.Session | Available |
| `SessionStore` | bff.SessionStore and bff.SharedSessionStore | Available |
| `sessionStoreMaxAgeMs` | bff.SessionStoreMaxAge | Available |
| `StoredSessionData` | bff.StoredSession | Available |
| `storedSessionData` | bff.Session.Stored | Available |
| `supportsBackchannelLogout` | bff.BackchannelLogoutOptions.Store (required interface) | Available |

## `@udibo/oauth2/hono/bff/testing`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `CreateTestSessionOptions` | bff.Session | Available |
| `createTestSession` | bfftest.TestSessions.Create | Available |
| `CreateAuthenticatedTestSessionOptions` | bfftest.AuthenticatedSessionOptions | Available |
| `createAuthenticatedTestSession` | bfftest.TestSessions.CreateAuthenticated | Available |
| `forceTokenExpiry` | bfftest.TestSessions.ForceTokenExpiry | Available |
| `readTestSession` | bfftest.TestSessions.Read | Available |
| `SessionStoreContractOptions` | factory returning contracttest.SessionFixture | Available |
| `runSessionStoreContractTests` | contracttest.BFFSessions | Available |

## `@udibo/oauth2/hono/identity`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `HonoIdentityPaths` | identity.HandlerPaths | Available |
| `HonoIdentityCsrfOptions` | identity.HandlerOptions.Origin and AllowedOrigins | Available |
| `HonoIdentityOptions` | identity.HandlerOptions | Available |
| `honoIdentityRoutes` | identity.NewHandler | Available |

## `@udibo/oauth2/hono/log`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `redactedRequestTarget` | RedactedRequestTarget | Available |
| `requestLogger` | RequestLogger with log/slog | Available |

## `@udibo/oauth2/express/bff`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `AuthRequestStorageFactory` | bff.Options.ResolveAuthRequests | Available |
| `EncryptedCookieAuthRequestStorage` | bff.EncryptedCookieOptions and bff.CookieKeys | Available |
| `MemoryAuthRequestStorageFactory` | bff.Options.AuthRequests with oauth2.NewMemoryAuthRequestStorage | Available |
| `ExpressBffResourceServer` | bff.Handler.Protect with ResourceServerOptions | Available |
| `ExpressBffOptions` | bff.Options and host-specific net/http routing | Available |
| `ExpressBff` | bff.Handler | Available |
| `ExpressRequest` | *http.Request | Available |
| `ExpressResponse` | http.ResponseWriter | Available |
| `ExpressMiddleware` | func(http.Handler) http.Handler | Available |
| `ExpressBffCookieOptions` | bff.BrowserCookieOptions and bff.Options | Available |
| `ExpressBffPaths` | bff.Paths | Available |
| `ExpressBffCsrfOptions` | bff.CSRFOptions with origin checks | Available |
| `ExpressBffBackchannelOptions` | bff.BackchannelLogoutOptions | Available |
| `BffCallbackError` | bff.CallbackError | Available |
| `BackchannelLogoutSubject` | LogoutSubject | Available |
| `SessionCookieTooLargeError` | bff.SessionCookieTooLargeError | Available |
| `AuthRequestCookieOptions` | bff.BrowserCookieOptions and bff.Options | Available |
| `EncryptedCookieAuthRequestStorageOptions` | bff.EncryptedCookieOptions | Available |
| `DEFAULT_PROXY_FORWARD_HEADERS` | bff.DefaultProxyForwardHeaders | Available |
| `ExpressBffProxyOptions` | bff.ProxyOptions and Options.ProxyBase | Available |
| `BackchannelLogoutStore` | bff.BackchannelLogoutStore | Available |
| `BoundedSessionStore` | bff.BoundedSessionStore | Available |
| `DEFAULT_SESSION_MAX_AGE_MS` | bff.DefaultSessionMaxAge | Available |
| `EncryptedCookieSessionStore` | bff.EncryptedCookieOptions and bff.CookieKeys | Available |
| `EncryptedCookieSessionStoreOptions` | bff.EncryptedCookieOptions and Options.SessionCookieMaxAge | Available |
| `matchesLogout` | bff.LogoutBinding.Matches | Available |
| `MemorySessionStore` | bff.MemorySessionStore | Available |
| `MemorySessionStoreOptions` | clock and maximum age passed to bff.NewMemorySessionStore | Available |
| `RefreshLease` | bff.SessionLease | Available |
| `RefreshLockStore` | bff.SessionStore.WithRefreshLock | Available |
| `restoreSessionData` | bff.StoredSession.Restore | Available |
| `SessionData` | bff.Session | Available |
| `SessionStore` | bff.SessionStore and bff.SharedSessionStore | Available |
| `sessionStoreMaxAgeMs` | bff.SessionStoreMaxAge | Available |
| `StoredSessionData` | bff.StoredSession | Available |
| `storedSessionData` | bff.Session.Stored | Available |
| `supportsBackchannelLogout` | bff.BackchannelLogoutOptions.Store (required interface) | Available |

## `@udibo/oauth2/express/resource-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ExpressResourceServerConstructor` | NewResourceServer | Available |
| `ExpressResourceServer` | ResourceServer.Protect (net/http) | Available |
| `ExpressMiddleware` | func(http.Handler) http.Handler | Available |
| `ExpressNextFunction` | next.ServeHTTP | Available |
| `ExpressRequest` | *http.Request | Available |
| `ExpressResponse` | http.ResponseWriter | Available |
| `OAUTH2_CONTEXT_KEY` | RequestToken (private Go context key) | Available |

## `@udibo/oauth2/express/authorization-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ExpressAuthenticateUserFn` | AuthorizationCodeGrant.Authenticate | Available |
| `ExpressHandleConsentFn` | AuthorizationCodeGrant.Consent | Available |
| `ExpressRoutesOptions` | AuthorizationCodeGrant.Authenticate and Consent | Available |
| `ExpressAuthorizeHandlerOptions` | AuthorizationCodeGrant | Available |
| `ExpressAuthorizationServerConstructor` | NewAuthorizationServer | Available |
| `ExpressAuthorizationServer` | AuthorizationServer.ServeHTTP | Available |
| `ExpressMiddleware` | func(http.Handler) http.Handler | Available |
| `ExpressNextFunction` | next.ServeHTTP | Available |
| `ExpressRequest` | *http.Request | Available |
| `ExpressResponse` | http.ResponseWriter | Available |

## `@udibo/oauth2/react`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `OAuth2Context` | Browser UI | TypeScript |
| `OAuth2ContextValue` | Browser UI | TypeScript |
| `OAuth2State` | Browser UI | TypeScript |
| `OAuth2Provider` | Browser UI | TypeScript |
| `OAuth2ProviderProps` | Browser UI | TypeScript |
| `useBffClient` | Browser UI | TypeScript |
| `useDirectClient` | Browser UI | TypeScript |
| `useOAuth2` | Browser UI | TypeScript |
| `UseOAuth2Result` | Browser UI | TypeScript |
| `useAuthorization` | Browser UI | TypeScript |
| `RequireAuth` | Browser UI | TypeScript |
| `RequireAuthProps` | Browser UI | TypeScript |
| `OAuth2Callback` | Browser UI | TypeScript |
| `OAuth2CallbackProps` | Browser UI | TypeScript |

## `@udibo/oauth2/react/components`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `useAuthForm` | Browser UI | TypeScript |
| `AuthFieldProps` | Browser UI | TypeScript |
| `AuthFormState` | Browser UI | TypeScript |
| `AuthFormStatus` | Browser UI | TypeScript |
| `UseAuthFormOptions` | Browser UI | TypeScript |
| `AccountActionHandler` | Browser UI | TypeScript |
| `AccountActionResult` | Browser UI | TypeScript |
| `AuthFormClassNames` | Browser UI | TypeScript |
| `AuthFormErrors` | Browser UI | TypeScript |
| `AuthFormResult` | Browser UI | TypeScript |
| `AuthFormValues` | Browser UI | TypeScript |
| `AuthSubmitHandler` | Browser UI | TypeScript |
| `BaseAuthFormProps` | Browser UI | TypeScript |
| `BaseClassNames` | Browser UI | TypeScript |
| `PasskeyOption` | Browser UI | TypeScript |
| `SocialProvider` | Browser UI | TypeScript |
| `SocialProvidersProps` | Browser UI | TypeScript |
| `AuthFormClassNamesProvider` | Browser UI | TypeScript |
| `useAuthFormClassNames` | Browser UI | TypeScript |
| `AuthFormClassNamesProviderProps` | Browser UI | TypeScript |
| `SignInForm` | Browser UI | TypeScript |
| `SignInFormProps` | Browser UI | TypeScript |
| `SignInLabels` | Browser UI | TypeScript |
| `SignInValues` | Browser UI | TypeScript |
| `SignUpForm` | Browser UI | TypeScript |
| `SignUpFormProps` | Browser UI | TypeScript |
| `SignUpLabels` | Browser UI | TypeScript |
| `SignUpValues` | Browser UI | TypeScript |
| `RequestPasswordResetForm` | Browser UI | TypeScript |
| `RequestPasswordResetFormProps` | Browser UI | TypeScript |
| `RequestPasswordResetLabels` | Browser UI | TypeScript |
| `RequestPasswordResetValues` | Browser UI | TypeScript |
| `ResetPasswordForm` | Browser UI | TypeScript |
| `ResetPasswordFormProps` | Browser UI | TypeScript |
| `ResetPasswordLabels` | Browser UI | TypeScript |
| `ResetPasswordValues` | Browser UI | TypeScript |
| `MfaEnrollmentForm` | Browser UI | TypeScript |
| `MfaEnrollmentData` | Browser UI | TypeScript |
| `MfaEnrollmentFormProps` | Browser UI | TypeScript |
| `MfaEnrollmentLabels` | Browser UI | TypeScript |
| `MfaEnrollmentValues` | Browser UI | TypeScript |
| `MfaChallengeForm` | Browser UI | TypeScript |
| `MfaChallengeFormProps` | Browser UI | TypeScript |
| `MfaChallengeLabels` | Browser UI | TypeScript |
| `MfaChallengeMethod` | Browser UI | TypeScript |
| `MfaChallengeValues` | Browser UI | TypeScript |
| `UserMenu` | Browser UI | TypeScript |
| `UserMenuClassNames` | Browser UI | TypeScript |
| `UserMenuLabels` | Browser UI | TypeScript |
| `UserMenuProps` | Browser UI | TypeScript |
| `SessionList` | Browser UI | TypeScript |
| `SessionListClassNames` | Browser UI | TypeScript |
| `SessionListItem` | Browser UI | TypeScript |
| `SessionListLabels` | Browser UI | TypeScript |
| `SessionListProps` | Browser UI | TypeScript |
| `SessionListState` | Browser UI | TypeScript |
| `LinkedAccounts` | Browser UI | TypeScript |
| `LinkedAccount` | Browser UI | TypeScript |
| `LinkedAccountsClassNames` | Browser UI | TypeScript |
| `LinkedAccountsLabels` | Browser UI | TypeScript |
| `LinkedAccountsProps` | Browser UI | TypeScript |
| `LinkedAccountsState` | Browser UI | TypeScript |
| `ApiKeys` | Browser UI | TypeScript |
| `ApiKeyCreateHandler` | Browser UI | TypeScript |
| `ApiKeyCreateInput` | Browser UI | TypeScript |
| `ApiKeyCreateResult` | Browser UI | TypeScript |
| `ApiKeyItem` | Browser UI | TypeScript |
| `ApiKeyPermissionOption` | Browser UI | TypeScript |
| `ApiKeysClassNames` | Browser UI | TypeScript |
| `ApiKeysLabels` | Browser UI | TypeScript |
| `ApiKeysProps` | Browser UI | TypeScript |
| `ChangePasswordForm` | Browser UI | TypeScript |
| `ChangePasswordFormProps` | Browser UI | TypeScript |
| `ChangePasswordLabels` | Browser UI | TypeScript |
| `ChangePasswordValues` | Browser UI | TypeScript |

## `@udibo/oauth2/react/testing`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `MockOAuth2ClientState` | Browser UI | TypeScript |
| `MockOAuth2Controls` | Browser UI | TypeScript |
| `MockOAuth2Client` | Browser UI | TypeScript |
| `MockBffClient` | Browser UI | TypeScript |
| `MockDirectClient` | Browser UI | TypeScript |
| `createMockOAuth2Client` | Browser UI | TypeScript |
| `createMockBffClient` | Browser UI | TypeScript |
| `createMockDirectClient` | Browser UI | TypeScript |
| `MockOAuth2ProviderProps` | Browser UI | TypeScript |
| `MockOAuth2Provider` | Browser UI | TypeScript |

## `@udibo/oauth2/testing`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ManualClock` | oauthtest.ManualClock | Available |
| `MemoryAuthorizationCodeService` | MemoryTokenStore and AuthorizationCodeGrant.IssueCode | Available |
| `MemoryAuthorizationCodeServiceOptions` | clock and ModelLookup passed to NewMemoryTokenStore | Available |
| `MemoryClientService` | oauthtest.Directory | Available |
| `MemoryClientServiceOptions` | oauthtest.ClientFixture and NewDirectory parameters | Available |
| `MemoryDeviceAuthorizationService` | MemoryTokenStore and DeviceCodeGrant | Available |
| `MemoryDeviceAuthorizationServiceOptions` | clock and ModelLookup passed to NewMemoryTokenStore | Available |
| `MemoryTokenStore` | MemoryTokenStore | Available |
| `MemoryTokenStoreOptions` | clock and ModelLookup passed to NewMemoryTokenStore | Available |
| `MemoryUserService` | oauthtest.Directory | Available |
| `MemoryUserServiceOptions` | oauthtest.UserFixture and NewDirectory parameters | Available |
| `MemoryUserShape` | User and oauthtest.UserFixture.Username | Available |
| `createMemoryAuthorizationServer` | oauthtest.NewServer | Available |
| `CreateMemoryAuthorizationServerOptions` | oauthtest.ServerOptions | Available |
| `MemoryAuthorizationServerClientSeed` | oauthtest.ClientFixture | Available |
| `MemoryAuthorizationServerGrants` | oauthtest.ServerOptions.Grants | Available |
| `MemoryAuthorizationServerHarness` | oauthtest.Server | Available |
| `MemoryAuthorizationServerUserSeed` | oauthtest.UserFixture | Available |
| `createFakeTenant` | tenant.New | Available |
| `FakeTenant` | tenant.Tenant | Available |
| `FakeTenantClient` | tenant.Client | Available |
| `FakeTenantGrant` | tenant.Grant | Available |
| `FakeTenantLinkedAccount` | tenant.LinkedAccount and Tenant.LinkAccount | Available |
| `FakeTenantMachinePermission` | tenant.Client.MachinePermissions | Available |
| `FakeTenantMembership` | tenant.Membership | Available |
| `FakeTenantOptions` | tenant.Options | Available |
| `FakeTenantOrganization` | tenant.Organization | Available |
| `FakeTenantOrganizationRole` | tenant.OrganizationRole | Available |
| `FakeTenantSignIn` | tenant.SignIn and Tenant.SignInAs | Available |
| `FakeTenantSubject` | tenant.Subject | Available |
| `FakeTenantTokenRequest` | tenant.TokenRequest | Available |
| `FakeTenantUser` | tenant.User | Available |
| `TestPasskeyAlgorithm` | passkey.Algorithm | Available |
| `TestPasskeyAuthenticateOptions` | oauthtest.AssertionOptions | Available |
| `TestPasskeyAuthenticator` | oauthtest.PasskeyAuthenticator | Available |
| `TestPasskeyAuthenticatorOptions` | oauthtest.PasskeyAuthenticatorOptions | Available |
| `TestPasskeyCredential` | oauthtest.TestCredential | Available |
| `TestPasskeyRegisterOptions` | oauthtest.RegistrationOptions and passkey.RegistrationResponse for malformed registration inputs | Available |

## `@udibo/oauth2/testing/contract`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `runUserServiceContractTests` | contracttest.Users | Available |
| `UserServiceContractOptions` | arguments to contracttest.Users | Available |
| `ClientServiceContractOptions` | arguments to contracttest.ClientAuthentication and ClientOwners | Available |
| `runClientServiceContractTests` | contracttest.ClientAuthentication and contracttest.ClientOwners | Available |
| `ContractTokenStore` | contracttest.FamilyStore | Available |
| `runTokenStoreContractTests` | contracttest.TokenPersistence (bound client and verifier) | Available |
| `TokenStoreContractOptions` | fixture factory passed to contracttest.TokenPersistence | Available |
| `runTokenGeneratorContractTests` | contracttest.TokenGenerator | Available |
| `runTokenPolicyContractTests` | contracttest.TokenPolicy | Available |
| `TokenGeneratorContractOptions` | arguments to contracttest.TokenGenerator | Available |
| `TokenPolicyContractOptions` | arguments to contracttest.TokenPolicy | Available |
| `runTokenExchangeContractTests` | contracttest.Delegation | Available |
| `TokenExchangeContractOptions` | fixture factory passed to contracttest.Delegation | Available |
| `DpopReplayStoreContractOptions` | fixture factory passed to contracttest.DPoPReplayStore | Available |
| `DpopTokenStorageContractOptions` | fixture factory passed to contracttest.DPoPTokenStorage | Available |
| `runDpopReplayStoreContractTests` | contracttest.DPoPReplayStore | Available |
| `runDpopTokenStorageContractTests` | contracttest.DPoPTokenStorage | Available |
| `RotationTokenStore` | RefreshTokenStore | Available |
| `runTokenRotationContractTests` | contracttest.TokenPersistence, RefreshRotation, IndependentRefreshRotation and HeldClaims | Available |
| `TokenRotationBarriers` | contracttest.HeldClaimFixture.HoldNextInsert | Available |
| `TokenRotationContractOptions` | fixture factories passed to contracttest.RefreshRotation, TokenPersistence and HeldClaims | Available |
| `TokenRotationContractServices` | contracttest.HeldClaimFixture and RefreshTokenStore | Available |
| `CodeExchangeBarriers` | contracttest.HeldClaimFixture.HoldNextInsert | Available |
| `CodeExchangeContractOptions` | fixture factories passed to contracttest.CodeExchange, IndependentCodeExchange, CodeClaims and HeldClaims | Available |
| `CodeExchangeContractServices` | contracttest.ExchangeStore and GrantSubject | Available |
| `runCodeExchangeContractTests` | contracttest.CodeExchange, IndependentCodeExchange, CodeClaims, HeldClaims and grant replay integration tests | Available |
| `DeviceCodeExchangeBarriers` | contracttest.HeldClaimFixture.HoldNextInsert | Available |
| `DeviceCodeExchangeContractOptions` | fixture factories passed to contracttest.CodeExchange, IndependentDeviceCodeExchange, CodeClaims and HeldClaims | Available |
| `DeviceCodeExchangeContractServices` | contracttest.ExchangeStore and GrantSubject | Available |
| `runDeviceCodeExchangeContractTests` | contracttest.CodeExchange, IndependentDeviceCodeExchange, CodeClaims and HeldClaims | Available |
| `runTokenReaderContractTests` | contracttest.TokenReader | Available |
| `TokenReaderContractFixture` | reader, expected token and rejected token passed to contracttest.TokenReader | Available |
| `TokenReaderContractOptions` | arguments to contracttest.TokenReader | Available |
| `AuthorizationCodeServiceContractOptions` | fixture factory passed to contracttest.AuthorizationCodes | Available |
| `runAuthorizationCodeServiceContractTests` | contracttest.AuthorizationCodes and issuer code generation tests | Available |
| `DeviceAuthorizationServiceContractOptions` | fixture factory passed to contracttest.DeviceAuthorizations | Available |
| `runDeviceAuthorizationServiceContractTests` | contracttest.DeviceAuthorizations and issuer code generation test | Available |
| `MfaStoreContractOptions` | fixture factory passed to contracttest.MFA | Available |
| `runMfaStoreContractTests` | contracttest.MFA | Available |
| `PasskeyChallengeStoreContractOptions` | fixture factory passed to contracttest.Passkeys | Available |
| `PasskeyStoreContractOptions` | fixture factory passed to contracttest.Passkeys | Available |
| `runPasskeyChallengeStoreContractTests` | contracttest.Passkeys | Available |
| `runPasskeyStoreContractTests` | contracttest.Passkeys | Available |
| `runTokenFlowStoreContractTests` | contracttest.TokenFlows | Available |
| `TokenFlowStoreContractOptions` | fixture factory passed to contracttest.TokenFlows | Available |
| `OtpStoreContractOptions` | fixture factories passed to contracttest.EmailCodes and SingleActiveEmailCodes | Available |
| `runOtpStoreContractTests` | contracttest.EmailCodes (multiple active records per pair) | Available |
| `RateLimitStoreContractOptions` | fixture factory passed to contracttest.RateLimits | Available |
| `runRateLimitStoreContractTests` | contracttest.RateLimits | Available |
| `LockoutStoreContractOptions` | fixture factory passed to contracttest.Lockouts | Available |
| `runLockoutStoreContractTests` | contracttest.Lockouts | Available |
| `AuthRequestStorageContractOptions` | fixture factories passed to contracttest.AuthRequests, PrivateAuthRequests and IndependentAuthRequests | Available |
| `runAuthRequestStorageContractTests` | contracttest.AuthRequests, PrivateAuthRequests and IndependentAuthRequests | Available |
| `DiscoveryCacheContractOptions` | fixture factory passed to contracttest.DiscoveryCache | Available |
| `runDiscoveryCacheContractTests` | contracttest.DiscoveryCache | Available |
| `runTenantContractTests` | contracttest.Tenant | Available |
| `TenantContractClient` | tenant.Client | Available |
| `TenantContractFixture` | contracttest.TenantFixture | Available |
| `TenantContractMachineClientOptions` | tenant.Client.Scopes, MachinePermissions and Secret | Available |
| `TenantContractMachinePermission` | tenant.Client.MachinePermissions | Available |
| `TenantContractOptions` | contracttest.TenantOptions | Available |
| `TenantContractProfile` | tenant.User | Available |
| `TenantContractSignInOptions` | tenant.SignIn and the contract browser cookie | Available |
| `TenantContractTokens` | ClientToken returned through the tenant token endpoint | Available |
| `IdentityUserContractProfile` | contracttest.IdentityProfile | Available |
| `IdentityUserStoreContractFixture` | contracttest.IdentityUserFixture | Available |
| `IdentityUserStoreContractOptions` | contracttest.IdentityUsers parameters | Available |
| `runIdentityUserStoreContractTests` | contracttest.IdentityUsers | Available |
| `IdentitySessionContractState` | contracttest.SessionState | Available |
| `ListableSessionServiceContractFixture` | contracttest.SessionFixture | Available |
| `ListableSessionServiceContractOptions` | factory returning contracttest.SessionFixture | Available |
| `RevocableSessionServiceContractFixture` | contracttest.SessionFixture | Available |
| `RevocableSessionServiceContractOptions` | factory returning contracttest.SessionFixture | Available |
| `runListableSessionServiceContractTests` | contracttest.ListableSessions | Available |
| `runRevocableSessionServiceContractTests` | contracttest.RevocableSessions | Available |

## `@udibo/oauth2/crypto`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `timingSafeEqualString` | crypto/subtle.ConstantTimeCompare on []byte | Available |
| `base64urlEncode` | encoding/base64.RawURLEncoding.EncodeToString | Available |
| `base64urlDecode` | oauthcrypto.DecodeBase64URL | Available |
| `randomToken` | oauthcrypto.RandomToken | Available |
| `deriveSealKey` | oauthcrypto.DeriveSealKey | Available |
| `seal` | oauthcrypto.SealKey.Seal | Available |
| `unseal` | oauthcrypto.SealKey.Open | Available |
| `sealJson` | oauthcrypto.SealKey.SealJSON | Available |
| `unsealJson` | oauthcrypto.SealKey.OpenJSON | Available |
| `sha256Hash` | crypto/sha256.Sum256 and encoding/hex.EncodeToString | Available |
| `toArrayBuffer` | []byte | Available |

## `@udibo/oauth2/clock`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `Clock` | Clock | Available |
| `systemClock` | time.Now supplied by the application | Available |
| `epochSeconds` | time.Time.Unix | Available |

## `@udibo/oauth2/url`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `DEFAULT_MAX_RETURN_TO_LENGTH` | bff.DefaultMaxReturnToLength | Available |
| `SafeReturnToOptions` | bff.ReturnToOptions | Available |
| `safeReturnTo` | bff.SafeReturnTo | Available |
| `LoginContinuationOptions` | bff.LoginContinuationOptions | Available |
| `loginContinuation` | bff.LoginContinuation | Available |
