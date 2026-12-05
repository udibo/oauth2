# TypeScript to Go export map

This inventory covers 811 public TypeScript exports, grouped by import path. Go names refer to the root oauth2 package unless a different package is named. Partial entries link to the remaining work. Browser components use the TypeScript implementation.

Regenerate from the repository with `node go/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints.

## Client and handler methods

| TypeScript operation | Go operation |
| --- | --- |
| DirectClient.login and handleAuthorizationCallback | DirectClient.Authorize and AuthorizationRequest.Callback |
| DirectClient.refresh and revoke | DirectClient.Refresh and DirectClient.Revoke |
| DirectClient.request | DirectClient.DoResource or DoResourceWithRefresh |
| ResourceServer bearer and DPoP authentication | BearerHandler or DPoPHandler, followed by RequestToken |
| Serialize an OAuth error or Problem Details response | Error.Write with OAuthFormat or ProblemDetailsFormat |

## `@udibo/oauth2/server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `AccessTokenFormat` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `ClientCredentials` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `ClientInterface` | Client | Available |
| `AuthorizeAuthenticationRequest` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthenticationContext` | AuthenticationContext | Available |
| `AuthenticationRequest` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `ActorClaim` | Actor | Available |
| `IntrospectionResponse` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `RefreshToken` | RefreshCredential | Partial · [#422](https://github.com/udibo/oauth2/issues/422) |
| `Token` | Token | Available |
| `TokenConfirmation` | Confirmation | Available |
| `TokenResponse` | ClientToken | Partial · [#424](https://github.com/udibo/oauth2/issues/424) |
| `UserInterface` | User | Available |
| `ScopeInterface` | []string | Partial · [#421](https://github.com/udibo/oauth2/issues/421) |
| `BasicScope` | ParseScope and []string | Partial · [#421](https://github.com/udibo/oauth2/issues/421) |
| `ScopeConstructor` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `Authorization` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `authorizationFromClaims` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `AuthorizationFailure` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `AuthorizationInit` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `OrganizationContext` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `OrganizationMatch` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `OrganizationRequirement` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `RequireConditions` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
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
| `isOAuth2Error` | Error, constructed with the corresponding OAuth error code | Available |
| `LoginRequiredError` | Error, constructed with the corresponding OAuth error code | Available |
| `OAuth2Error` | Error, NewError | Available |
| `RequestNotSupportedError` | Error, constructed with the corresponding OAuth error code | Available |
| `RequestUriNotSupportedError` | Error, constructed with the corresponding OAuth error code | Available |
| `ServerError` | Error, constructed with the corresponding OAuth error code | Available |
| `SlowDownError` | Error, constructed with the corresponding OAuth error code | Available |
| `TemporarilyUnavailableError` | Error, constructed with the corresponding OAuth error code | Available |
| `toOAuth2Error` | Error, constructed with the corresponding OAuth error code | Available |
| `UnauthorizedClientError` | Error, constructed with the corresponding OAuth error code | Available |
| `UnsupportedGrantTypeError` | Error, constructed with the corresponding OAuth error code | Available |
| `UnsupportedResponseTypeError` | Error, constructed with the corresponding OAuth error code | Available |
| `UnsupportedTokenTypeError` | Error, constructed with the corresponding OAuth error code | Available |
| `UseDpopNonceError` | Error, constructed with the corresponding OAuth error code | Available |
| `OAuth2ErrorClass` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `OAuth2ErrorOptions` | ErrorOptions | Available |
| `OAuth2ProblemDetailsExtensions` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `AuthenticationOutcome` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `satisfiesAuthenticationRequest` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `TokenReaderInterface` | TokenReader | Available |
| `DPOP_SIGNING_ALGORITHMS` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `MemoryDpopReplayStore` | MemoryDPoPReplayStore | Available |
| `verifyDpopProof` | DPoPVerifier.Verify | Available |
| `DpopNonceOptions` | DPoPNoncePolicy | Available |
| `DpopOptions` | DPoPVerifier | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `DpopProof` | DPoPVerifier.Verify returns the verified thumbprint | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `DpopProofTarget` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `DpopReplayStore` | DPoPReplayStore | Available |
| `checkRedirectUriPattern` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `isRedirectUriPattern` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `matchRedirectUri` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `IsPublicSuffix` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RedirectUriPatternRule` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RedirectUriPatternViolation` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |

## `@udibo/oauth2/server/authorization`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `EndSessionContext` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `EndSessionResult` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `EndSessionFn` | EndSession | Partial · [#427](https://github.com/udibo/oauth2/issues/427) |
| `UncheckedServices` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `ServedBy` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthorizationServerGrants` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthorizationServerServices` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthorizationServerContext` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthorizationServerOptions` | AuthorizationServerOptions | Partial · [#427](https://github.com/udibo/oauth2/issues/427) |
| `RotatedOutRevocationEvent` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthorizeAuthenticationRequest` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthenticateUserFn` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `HandleConsentFn` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `ResolvedEndpoints` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `EndpointKey` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `BUILT_IN_GRANT_TYPES` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `ENDPOINT_PATHS` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `ENDPOINT_METHODS` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthorizationServer` | AuthorizationServer | Partial · [#427](https://github.com/udibo/oauth2/issues/427) |
| `localAuthServerFetch` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `AuthenticatedClient` | AuthenticatedClient | Available |
| `authenticateRequestClient` | AuthenticateClient | Available |
| `ClientAuthenticationMethod` | ClientAuthMethod | Available |
| `acceptScope` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `bindingExtensions` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `capAtFamilyExpiry` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `generateToken` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `GenerateTokenRequest` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `Grant` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `GrantOptions` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `GrantServiceRequirements` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `grantServiceRequirements` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `GrantServices` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `GrantSettings` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `grantSettings` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `parseScope` | ParseScope | Partial · [#421](https://github.com/udibo/oauth2/issues/421) |
| `saveIssuedToken` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenRequest` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenRequestBinding` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `AuthorizationCodeGrant` | AuthorizationCodeGrant | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `AuthorizationCodeGrantOptions` | AuthorizationCodeGrant.Approve and AuthorizationServerOptions | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `AuthorizationCodeGrantServices` | ServerServices and AuthorizationCodeStore | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `CodeReuseEvent` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `GenerateAuthorizationCodeOptions` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `ClientCredentialsGrant` | ClientCredentialsGrant | Available |
| `ClientCredentialsGrantOptions` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `ClientCredentialsGrantServices` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `checkClientTokenSizes` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `CheckClientTokenSizesOptions` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `ClientTokenSizes` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `jwtTokenGenerator` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `JwtTokenGeneratorOptions` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `DEFAULT_MAX_ID_TOKEN_BYTES` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `exportSigningKeyJwk` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `GenerateSigningKeyOptions` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `generateSigningKey` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `importSigningKeyJwk` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RotatingSigningKeyProvider` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RotatingSigningKeyProviderOptions` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `SIGNING_ALGORITHMS` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `SigningAlgorithm` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `SigningKey` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `SigningKeyProvider` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `signJwt` | oauthcrypto.SignRS256 | Partial · [#421](https://github.com/udibo/oauth2/issues/421) |
| `StaticSigningKeyProvider` | NewSigningKeys | Partial · [#427](https://github.com/udibo/oauth2/issues/427) |
| `JwtAccessTokenClient` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `TokenSize` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `verifyJwt` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `VerifyJwtOptions` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RefreshTokenGrant` | RefreshTokenGrant | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `RefreshTokenGrantOptions` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `RefreshTokenGrantServices` | ServerServices and RefreshTokenStore | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenReuseEvent` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `PasswordGrant` | PasswordGrant | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `PasswordGrantOptions` | PasswordGrant.Authenticate | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `PasswordGrantServices` | ServerServices and PasswordGrant.Authenticate | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `DeviceAuthorizationGrant` | DeviceCodeGrant | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `DeviceAuthorizationGrantOptions` | DeviceCodeGrant fields | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `DeviceAuthorizationGrantServices` | ServerServices and DeviceAuthorizationStore | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenExchangeGrant` | TokenExchangeGrant | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenExchangeContext` | TokenExchangeContext | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenExchangeEvent` | Pending | [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenExchangeGrantOptions` | TokenExchangeGrant.MayAct and ServerServices.ResourcePolicy | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `TokenExchangeGrantServices` | ServerServices | Partial · [#428](https://github.com/udibo/oauth2/issues/428) |
| `AccessTokenExtensions` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `AccessTokenRequest` | AccessTokenRequest | Available |
| `AuthorizationCodeTokenStore` | AuthorizationCodeTokenStore | Available |
| `CodeExchange` | CodeExchange, SettleCodeExchange | Available |
| `defaultTokenPolicy` | NewDefaultTokenPolicy | Available |
| `DefaultTokenPolicyOptions` | TokenPolicyOptions | Available |
| `DeviceCodeTokenStore` | DeviceCodeTokenStore | Available |
| `opaqueTokenGenerator` | OpaqueTokenGenerator | Available |
| `RefreshTokenRequest` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `RefreshTokenStore` | RefreshTokenStore | Available |
| `ResourcePolicy` | ResourcePolicy | Available |
| `ResourcePolicyContext` | grant type argument of ResourcePolicy | Available |
| `ScopeDecision` | ScopeDecision | Available |
| `TokenGenerator` | TokenGenerator | Available |
| `TokenPolicy` | TokenPolicy | Available |
| `TokenStore` | TokenStore | Available |
| `TokenTypeHint` | TokenHint | Available |
| `ClientServiceInterface` | ServerClients | Partial · [#422](https://github.com/udibo/oauth2/issues/422) |
| `AuthorizationCodeServiceDefaults` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `authorizationCodeServiceDefaults` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `AuthorizationCodeServiceDefaultsOptions` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `AuthorizationCodeServiceInterface` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `DeviceAuthorizationKey` | DeviceKey | Available |
| `DeviceAuthorizationServiceInterface` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `deviceAuthorizationKey` | ByDeviceCode, ByUserCode | Available |
| `UserServiceInterface` | Pending | [#422](https://github.com/udibo/oauth2/issues/422) |
| `AuthorizationCode` | AuthorizationCode | Available |
| `AuthorizeParameters` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `AuthenticationRequest` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `AuthenticationOutcome` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `satisfiesAuthenticationRequest` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `DeviceAuthorization` | DeviceAuthorization | Available |
| `AuthorizationServerMetadata` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `DeviceAuthorizationResponse` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `ErrorResponse` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `OAuth2ErrorCode` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `challengeMethods` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `CODE_VERIFIER_MAX_LENGTH` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `CODE_VERIFIER_MIN_LENGTH` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `CODE_VERIFIER_PATTERN` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `generateCodeChallenge` | S256Challenge (S256) | Available |
| `generateCodeVerifier` | NewVerifier | Available |
| `generateState` | NewVerifier | Available |
| `getChallengeMethod` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `validateCodeChallenge` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `validateCodeVerifier` | ValidVerifier | Available |
| `verifyCodeChallenge` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `ChallengeMethod` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `ChallengeMethods` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `encodeBasicAuth` | BasicAuth | Available |
| `parseBasicAuth` | ParseBasicAuth | Available |
| `tryParseBasicAuth` | ParseBasicAuth | Available |
| `BasicAuth` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `checkRedirectUriPattern` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `isRedirectUriPattern` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `matchRedirectUri` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `IsPublicSuffix` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RedirectUriPatternRule` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `RedirectUriPatternViolation` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |

## `@udibo/oauth2/server/resource`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `BEARER_TOKEN` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `DPOP_TOKEN` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `ResourceServerServices` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `ResourceServerContext` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `ResourceServerOptions` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `AuthenticatedContext` | RequestToken | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `ResourceServer` | BearerHandler, DPoPHandler and RequestToken | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `CombinedTokenReader` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `CombinedTokenReaderOptions` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |
| `IntrospectionTokenReader` | IntrospectionTokenReader | Available |
| `IntrospectionTokenReaderOptions` | IntrospectionTokenReader fields and DirectClientOptions | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `JwksTokenReader` | JWKSTokenReader | Available |
| `JwksTokenReaderOptions` | JWKSOptions | Available |
| `JwtAccessTokenClaims` | Pending | [#425](https://github.com/udibo/oauth2/issues/425) |

## `@udibo/oauth2/server/public-suffix`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `isPublicSuffix` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `publicSuffixListInfo` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |

## `@udibo/oauth2/client`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `BaseLoginOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `BaseOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `LoginRedirect` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `LogoutOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `LogoutRedirect` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `OAuth2ClientInterface` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `SessionState` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `SIGNED_OUT` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `UserInfoClaims` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `BffClient` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `BffClientOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `BffEndpoints` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `AuthorizationCallbackResult` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `AuthorizationRedirect` | AuthorizationRequest | Partial · [#424](https://github.com/udibo/oauth2/issues/424) |
| `AuthorizedRequest` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `AuthorizationServerEndpoints` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `DeviceAuthorizationOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `DirectClient` | DirectClient | Partial · [#424](https://github.com/udibo/oauth2/issues/424) |
| `DirectClientOptions` | DirectClientOptions | Partial · [#424](https://github.com/udibo/oauth2/issues/424) |
| `ExchangeOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `ExchangeResult` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `IntrospectionResult` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `LoginOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `PollDeviceTokenOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `VerifyIssuerOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `createDpopProof` | DPoPKey.Proof | Available |
| `DpopKey` | DPoPKey | Available |
| `DpopProofClaims` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `generateDpopKey` | NewDPoPKey | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `DEFAULT_DISCOVERY_TTL_MS` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `DiscoveryCache` | DiscoveryCache | Available |
| `DiscoveryCacheEntry` | DiscoveryEntry | Available |
| `MemoryDiscoveryCache` | MemoryDiscoveryCache | Available |
| `MemoryDiscoveryCacheOptions` | NewMemoryDiscoveryCache parameters | Partial · [#423](https://github.com/udibo/oauth2/issues/423) |
| `AuthenticatedEvent` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `ErrorEvent` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `LoggedOutEvent` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `OAuth2ClientEvent` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `OAuth2ClientEventListener` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `TokenRefreshedEvent` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `AuthRequestRecord` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `AuthRequestStorage` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `MemoryAuthRequestStorage` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `MemoryAuthRequestStorageOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `MemoryRefreshTokenStorage` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `MemoryTokenStorage` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `RefreshTokenStorage` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `TokenBundle` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `TokenStorage` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `checkPermissions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `CheckPermissionsOptions` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `CheckPermissionsResult` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `CheckResource` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `Authorization` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `authorizationFromClaims` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `OrganizationContext` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `OrganizationMatch` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `OrganizationRequirement` | Pending | [#424](https://github.com/udibo/oauth2/issues/424) |
| `isOAuth2Error` | Error, constructed with the corresponding OAuth error code | Available |
| `OAuth2Error` | Error, NewError | Available |
| `IndexedDBRefreshTokenStorage` | Browser API | TypeScript |
| `IndexedDBRefreshTokenStorageOptions` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorage` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorageOptions` | Browser API | TypeScript |

## `@udibo/oauth2/identity`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `DEFAULT_PBKDF2_ITERATIONS` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `generateSalt` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `hashPassword` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `LEGACY_PBKDF2_ITERATIONS` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordCredential` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordHasherLike` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordHashParams` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordIdentityService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordIdentityServiceOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PBKDF2_SHA256` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `verifyPassword` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `classifyIdentifier` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `createIdentifierResolver` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentifierKind` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentifierLookups` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CreatedToken` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CreateTokenOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MemoryTokenFlowStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ResolvedToken` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TokenFlowRecord` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TokenFlowService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TokenFlowServiceOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TokenFlowStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TokenPurpose` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TokenStatus` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `buildResetUrl` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `buildSignInUrl` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `buildTokenUrl` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `buildUnlockUrl` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `buildVerificationUrl` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CodeDeliveryHook` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CodeDeliveryMessage` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DeliveryHook` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DeliveryHooks` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DeliveryMessage` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `createSignInLinkBinding` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `SIGN_IN_LINK_BINDING_PARAM` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `SignInLinkBinding` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `verifySignInLinkBinding` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `isRecentlyAuthenticated` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ListableSessionService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RevocableSessionService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `SessionSummary` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `supportsSessionListing` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ConsumeSignInLinkOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ConsumeSignInLinkResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityRateLimiters` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityServiceOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityUser` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityUserStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ReplaceCredentialBinding` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `UnlockAccountResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyEmailInput` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyEmailResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifySignInCodeResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `EmailOtpService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `EmailOtpServiceOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MemoryOtpStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OtpRecord` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OtpStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RequestedOtp` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RequestOtpOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyOtpOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyOtpResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AccountLockout` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AccountLockoutLike` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AccountLockoutOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `LockoutFailureResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `LockoutRecord` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `LockoutStatus` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `LockoutStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MemoryLockoutStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MemoryLockoutStoreOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityEvent` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityEventHook` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `SignInCodeFailureReason` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `SignInFailureReason` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityError` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityErrorCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityErrorOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `IdentityErrorStatus` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `identityErrorStatus` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `isIdentityError` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MemoryRateLimitStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RateLimiter` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RateLimiterLike` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RateLimiterOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RateLimitResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RateLimitStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CaptchaOutcome` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CaptchaProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CaptchaVerifyContext` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `CaptchaVerifyResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `verifyCaptcha` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyCaptchaOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `assertPasswordPolicy` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `checkPasswordPolicy` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordPolicy` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordPolicyResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `BreachedPasswordOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `breachedPasswordValidator` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |

## `@udibo/oauth2/identity/external`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ExternalAuthError` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthErrorCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `isExternalAuthError` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthorizationUrlInput` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthTransient` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalProfile` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalProfileInput` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DEFAULT_MAX_TRANSIENT_AGE_MS` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthFinishInput` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthFlow` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthFlowOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthStartInput` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `ExternalAuthStartResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `oidcProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OidcProviderOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AzpPolicy` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DEFAULT_DISCOVERY_TTL_MS` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DiscoveryCache` | DiscoveryCache | Available |
| `DiscoveryCacheEntry` | DiscoveryEntry | Available |
| `MemoryDiscoveryCache` | MemoryDiscoveryCache | Available |
| `MemoryDiscoveryCacheOptions` | NewMemoryDiscoveryCache parameters | Partial · [#423](https://github.com/udibo/oauth2/issues/423) |
| `googleProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `GoogleProviderOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `githubProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `GithubProviderOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OAuth2ProfileMapper` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OAuth2ProfileMapping` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `oauth2Provider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OAuth2ProviderOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OAuth2TokenResult` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `discordProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DiscordProviderOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `appleProvider` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AppleProviderOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `APPLE_AUDIENCE` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AppleClientSecretFactory` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `AppleClientSecretOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `createAppleClientSecretFactory` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `generateAppleClientSecret` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |

## `@udibo/oauth2/identity/mfa`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `buildOtpauthUri` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `decodeTotpSecret` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `GeneratedTotpSecret` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `generateTotpCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `GenerateTotpCodeOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `generateTotpSecret` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `OtpauthUriOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TotpAlgorithm` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `TotpVerification` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `verifyTotpCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyTotpCodeOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `GeneratedRecoveryCodes` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `generateRecoveryCodes` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `GenerateRecoveryCodesOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `hashRecoveryCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `normalizeRecoveryCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RECOVERY_CODE_LENGTH` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `RecoveryCodeVerification` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `verifyRecoveryCode` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `VerifyRecoveryCodeOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MemoryMfaStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaEnrollmentConfirmation` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaEnrollmentStart` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaEnrollmentStatus` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaService` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaServiceOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaStore` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaTotpOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaTotpRecord` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaVerification` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaVerifyFailureReason` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `MfaVerifyOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `StartEnrollmentOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |

## `@udibo/oauth2/identity/passkeys`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `DEFAULT_PASSKEY_ALGORITHMS` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `FinishPasskeyAuthenticationOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `FinishPasskeyRegistrationOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `MemoryPasskeyChallengeStore` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `MemoryPasskeyStore` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `Passkey` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PASSKEY_AMR` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyAddResult` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyAlgorithm` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyAuthenticationOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyAuthenticationResponse` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyCeremony` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyChallenge` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyChallengeStore` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyRegistration` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyRegistrationFailureReason` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyRegistrationOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyRegistrationResponse` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyRelyingParty` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyService` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyServiceOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyStore` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyUse` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyUser` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyVerification` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `PasskeyVerifyFailureReason` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `StartPasskeyAuthenticationOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |
| `StartPasskeyRegistrationOptions` | Pending | [#431](https://github.com/udibo/oauth2/issues/431) |

## `@udibo/oauth2/identity/migration`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `LegacyPasswordVerifier` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PasswordNotCheckedError` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `findLegacyVerifier` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `verifyLegacyPassword` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `PhcHash` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `parsePhc` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `Pbkdf2VerifierOptions` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |
| `pbkdf2Verifier` | Pending | [#430](https://github.com/udibo/oauth2/issues/430) |

## `@udibo/oauth2/hono/resource-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `HonoResourceServer` | net/http resource handlers | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `HonoResourceServerVariables` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `OAUTH2_CONTEXT_KEY` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |

## `@udibo/oauth2/hono/authorization-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `HonoAuthenticateUserFn` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `HonoHandleConsentFn` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `HonoRoutesOptions` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `HonoAuthorizeHandlerOptions` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `HonoAuthorizationServer` | AuthorizationServer.ServeHTTP | Partial · [#427](https://github.com/udibo/oauth2/issues/427) |

## `@udibo/oauth2/hono/bff`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `BackchannelLogoutSubject` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `BffCallbackError` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBff` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffBackchannelOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffCookieOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffCsrfOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffPaths` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffResourceServer` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `SessionCookieTooLargeError` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `AuthRequestCookieOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `AuthRequestStorageFactory` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `EncryptedCookieAuthRequestStorage` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `encryptedCookieAuthRequestStorage` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `EncryptedCookieAuthRequestStorageOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `MemoryAuthRequestStorageFactory` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `DEFAULT_PROXY_FORWARD_HEADERS` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `HonoBffProxyOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `BackchannelLogoutStore` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `BoundedSessionStore` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `DEFAULT_SESSION_MAX_AGE_MS` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `EncryptedCookieSessionStore` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `EncryptedCookieSessionStoreOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `MemorySessionStore` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `MemorySessionStoreOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `RefreshLease` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `RefreshLockStore` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `SessionData` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `SessionStore` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `sessionStoreMaxAgeMs` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `supportsBackchannelLogout` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |

## `@udibo/oauth2/hono/bff/testing`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `CreateTestSessionOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `createTestSession` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `CreateAuthenticatedTestSessionOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `createAuthenticatedTestSession` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `forceTokenExpiry` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `readTestSession` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `SessionStoreContractOptions` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |
| `runSessionStoreContractTests` | Pending | [#432](https://github.com/udibo/oauth2/issues/432) |

## `@udibo/oauth2/hono/identity`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `HonoIdentityPaths` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `HonoIdentityCsrfOptions` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `HonoIdentityOptions` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `honoIdentityRoutes` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |

## `@udibo/oauth2/hono/log`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `redactedRequestTarget` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `requestLogger` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |

## `@udibo/oauth2/express/resource-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ExpressResourceServer` | net/http resource handlers | Partial · [#425](https://github.com/udibo/oauth2/issues/425) |
| `ExpressMiddleware` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressNextFunction` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressRequestLike` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressResponseLike` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `OAUTH2_CONTEXT_KEY` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |

## `@udibo/oauth2/express/authorization-server`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `ExpressAuthenticateUserFn` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressHandleConsentFn` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressRoutesOptions` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressAuthorizeHandlerOptions` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressAuthorizationServer` | AuthorizationServer.ServeHTTP | Partial · [#427](https://github.com/udibo/oauth2/issues/427) |
| `ExpressMiddleware` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressNextFunction` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressRequestLike` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |
| `ExpressResponseLike` | Framework-specific adapter | [#434](https://github.com/udibo/oauth2/issues/434) |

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
| `ManualClock` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryAuthorizationCodeService` | MemoryTokenStore code operations | Partial · [#422](https://github.com/udibo/oauth2/issues/422) |
| `MemoryAuthorizationCodeServiceOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryClientService` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryClientServiceOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryDeviceAuthorizationService` | MemoryTokenStore device operations | Partial · [#422](https://github.com/udibo/oauth2/issues/422) |
| `MemoryDeviceAuthorizationServiceOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryTokenStore` | MemoryTokenStore | Partial · [#422](https://github.com/udibo/oauth2/issues/422) |
| `MemoryTokenStoreOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryUserService` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryUserServiceOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryUserShape` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `createMemoryAuthorizationServer` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `CreateMemoryAuthorizationServerOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryAuthorizationServerClientSeed` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryAuthorizationServerGrants` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryAuthorizationServerHarness` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `MemoryAuthorizationServerUserSeed` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `createFakeTenant` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenant` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantClient` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantGrant` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantLinkedAccount` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantMachinePermission` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantMembership` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantOrganization` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantOrganizationRole` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantSignIn` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantSubject` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantTokenRequest` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `FakeTenantUser` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `TestPasskeyAlgorithm` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `TestPasskeyAuthenticateOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `TestPasskeyAuthenticator` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `TestPasskeyAuthenticatorOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `TestPasskeyCredential` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |
| `TestPasskeyRegisterOptions` | Pending | [#434](https://github.com/udibo/oauth2/issues/434) |

## `@udibo/oauth2/testing/contract`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `runUserServiceContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `UserServiceContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `ClientServiceContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runClientServiceContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `ContractTokenStore` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenGeneratorContractTests` | contracttest.TokenGenerator | Partial · [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenPolicyContractTests` | contracttest.TokenPolicy | Partial · [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenGeneratorContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenPolicyContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenExchangeContractTests` | contracttest.Delegation | Available |
| `TokenExchangeContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `DpopReplayStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `DpopTokenStorageContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runDpopReplayStoreContractTests` | contracttest.DPoPReplayStore | Available |
| `runDpopTokenStorageContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `RotationTokenStore` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenRotationContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenRotationBarriers` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenRotationContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenRotationContractServices` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `CodeExchangeBarriers` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `CodeExchangeContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `CodeExchangeContractServices` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runCodeExchangeContractTests` | contracttest.CodeExchange | Partial · [#423](https://github.com/udibo/oauth2/issues/423) |
| `DeviceCodeExchangeBarriers` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `DeviceCodeExchangeContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `DeviceCodeExchangeContractServices` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runDeviceCodeExchangeContractTests` | contracttest.CodeExchange | Partial · [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenReaderContractTests` | contracttest.TokenReader | Available |
| `TokenReaderContractFixture` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenReaderContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `AuthorizationCodeServiceContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runAuthorizationCodeServiceContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `DeviceAuthorizationServiceContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runDeviceAuthorizationServiceContractTests` | contracttest.DeviceAuthorizations and issuer code generation test | Available |
| `MfaStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runMfaStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `PasskeyChallengeStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `PasskeyStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runPasskeyChallengeStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runPasskeyStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runTokenFlowStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TokenFlowStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `OtpStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runOtpStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `RateLimitStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runRateLimitStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `LockoutStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runLockoutStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `AuthRequestStorageContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runAuthRequestStorageContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `DiscoveryCacheContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runDiscoveryCacheContractTests` | contracttest.DiscoveryCache | Available |
| `runTenantContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractClient` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractFixture` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractMachineClientOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractMachinePermission` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractProfile` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractSignInOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `TenantContractTokens` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `IdentityUserContractProfile` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `IdentityUserStoreContractFixture` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `IdentityUserStoreContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runIdentityUserStoreContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `IdentitySessionContractState` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `ListableSessionServiceContractFixture` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `ListableSessionServiceContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `RevocableSessionServiceContractFixture` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `RevocableSessionServiceContractOptions` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runListableSessionServiceContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |
| `runRevocableSessionServiceContractTests` | Pending | [#423](https://github.com/udibo/oauth2/issues/423) |

## `@udibo/oauth2/crypto`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `timingSafeEqualString` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `base64urlEncode` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `base64urlDecode` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `randomToken` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `deriveSealKey` | oauthcrypto.DeriveSealKey | Available |
| `seal` | oauthcrypto.SealKey.Seal | Available |
| `unseal` | oauthcrypto.SealKey.Open | Available |
| `sealJson` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `unsealJson` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `sha256Hash` | Pending | [#427](https://github.com/udibo/oauth2/issues/427) |
| `toArrayBuffer` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |

## `@udibo/oauth2/clock`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `Clock` | Clock | Available |
| `systemClock` | time.Now supplied by the application | Available |
| `epochSeconds` | time.Time.Unix | Available |

## `@udibo/oauth2/url`

| TypeScript export | Go API | Status |
| --- | --- | --- |
| `DEFAULT_MAX_RETURN_TO_LENGTH` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `SafeReturnToOptions` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `safeReturnTo` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `LoginContinuationOptions` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
| `loginContinuation` | Pending | [#421](https://github.com/udibo/oauth2/issues/421) |
