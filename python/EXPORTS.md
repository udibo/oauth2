# TypeScript to Python export map

This inventory covers 845 public TypeScript exports, grouped by import path: 0 available in Python, 0 not ported with a reason, 103 browser-only, and the rest planned in the issue named. Python names are fully qualified; `from udibo import oauth2` is the usual import.

Regenerate from the repository with `node python/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints, and `tests/test_exports.py` imports every Python name an Available row gives.

## `@udibo/oauth2/server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `AccessTokenFormat` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ClientCredentials` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `Client` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthorizeAuthenticationRequest` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthenticationContext` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthenticationRequest` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ActorClaim` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `IntrospectionResponse` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `RefreshToken` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `Token` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `TokenConfirmation` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `TokenResponse` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `User` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OAuth2Types` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `Scope` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ScopeSyntaxError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `isSecretPlaceholder` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `Secret` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `SECRET_PLACEHOLDER` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `SecretInput` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `Authorization` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `authorizationFromClaims` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthorizationFailure` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthorizationInit` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OrganizationContext` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OrganizationMatch` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OrganizationRequirement` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `RequireConditions` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AccessDeniedError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AccountSelectionRequiredError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthorizationPendingError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ConsentRequiredError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ExpiredTokenError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InsufficientPermissionsError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InsufficientScopeError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InteractionRequiredError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidClientError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidDpopProofError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidGrantError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidRequestError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidScopeError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidTokenError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `InvalidTargetError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `isLocalOAuth2Error` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `isOAuth2Error` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `isUpstreamOAuth2Error` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `LoginRequiredError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OAuth2Error` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `RequestNotSupportedError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `RequestUriNotSupportedError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ServerError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `SlowDownError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `TemporarilyUnavailableError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `toOAuth2Error` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `UnauthorizedClientError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `UnsupportedGrantTypeError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `UnsupportedResponseTypeError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `UnsupportedTokenTypeError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `UseDpopNonceError` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OAuth2ErrorClass` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OAuth2ErrorOptions` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OAuth2ProblemDetailsExtensions` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthenticationOutcome` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `satisfiesAuthenticationRequest` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `TokenReader` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DPOP_SIGNING_ALGORITHMS` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `MemoryDpopReplayStore` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `verifyDpopProof` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `DpopNonceOptions` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `DpopOptions` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `DpopProof` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `DpopProofTarget` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `DpopReplayStore` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `checkRedirectUriPattern` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `isRedirectUriPattern` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `matchRedirectUri` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `IsPublicSuffix` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `RedirectUriPatternRule` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `RedirectUriPatternViolation` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |

## `@udibo/oauth2/server/authorization`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `EndSessionContext` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `EndSessionResult` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `EndSessionFn` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `UncheckedServices` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `ServedBy` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizationServerGrants` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizationServerServices` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizationServerContext` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizationServerOptions` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `RotatedOutRevocationEvent` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizeAuthenticationRequest` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthenticateUserFn` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `HandleConsentFn` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `ResolvedEndpoints` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `EndpointKey` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `BUILT_IN_GRANT_TYPES` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `isGrantType` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `ENDPOINT_PATHS` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `ENDPOINT_METHODS` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizationServerConstructor` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthorizationServer` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `localAuthServerFetch` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `AuthenticatedClient` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `authenticateRequestClient` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `ClientAuthenticationMethod` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `acceptScope` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `bindingExtensions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `capAtFamilyExpiry` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `generateToken` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `GenerateTokenRequest` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `Grant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `GrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `GrantServiceRequirements` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `grantServiceRequirements` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `GrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `GrantSettings` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `grantSettings` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `parseScope` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `saveIssuedToken` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenRequest` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenRequestBinding` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `AuthorizationCodeGrant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `AuthorizationCodeGrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `AuthorizationCodeGrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `CodeReuseEvent` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `GenerateAuthorizationCodeOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `ClientCredentialsGrant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `ClientCredentialsGrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `ClientCredentialsGrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `checkClientTokenSizes` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `CheckClientTokenSizesOptions` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `ClientTokenSizes` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `jwtTokenGenerator` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `JwtTokenGeneratorOptions` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `DEFAULT_MAX_ID_TOKEN_BYTES` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `exportSigningKeyJwk` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `GenerateSigningKeyOptions` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `generateSigningKey` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `importSigningKeyJwk` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `RotatingSigningKeyProvider` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `RotatingSigningKeyProviderOptions` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `SIGNING_ALGORITHMS` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `SigningAlgorithm` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `SigningKey` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `SigningKeyProvider` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `signJwt` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `StaticSigningKeyProvider` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `JwtAccessTokenClient` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `TokenSize` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `verifyJwt` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `VerifyJwtOptions` | Planned | [#702](https://github.com/udibo/oauth2/issues/702) |
| `RefreshTokenGrant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `RefreshTokenGrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `RefreshTokenGrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenReuseEvent` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `PasswordGrant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `PasswordGrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `PasswordGrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `DeviceAuthorizationGrant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `DeviceAuthorizationGrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `DeviceAuthorizationGrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenExchangeGrant` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenExchangeContext` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenExchangeEvent` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenExchangeGrantOptions` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `TokenExchangeGrantServices` | Planned | [#701](https://github.com/udibo/oauth2/issues/701) |
| `AccessTokenExtensions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AccessTokenRequest` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthorizationCodeTokenStore` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `CodeExchange` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `defaultTokenPolicy` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DefaultTokenPolicyOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceCodeTokenStore` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `opaqueTokenGenerator` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `RefreshTokenRequest` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `RefreshTokenStore` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ResourcePolicy` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ResourcePolicyContext` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ScopeDecision` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenGenerator` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenPolicy` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenStore` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenTypeHint` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ClientService` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthorizationCodeServiceDefaults` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `authorizationCodeServiceDefaults` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthorizationCodeServiceDefaultsOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthorizationCodeService` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceAuthorizationKey` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceAuthorizationService` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `deviceAuthorizationKey` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `UserService` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthorizationCode` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthorizeParameters` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthenticationRequest` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthenticationOutcome` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `satisfiesAuthenticationRequest` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `DeviceAuthorization` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `AuthorizationServerMetadata` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `DeviceAuthorizationResponse` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ErrorResponse` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `OAuth2ErrorCode` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `challengeMethods` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `CODE_VERIFIER_MAX_LENGTH` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `CODE_VERIFIER_MIN_LENGTH` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `CODE_VERIFIER_PATTERN` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `generateCodeChallenge` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `generateCodeVerifier` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `generateState` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `getChallengeMethod` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `validateCodeChallenge` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `validateCodeVerifier` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `verifyCodeChallenge` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ChallengeMethod` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `ChallengeMethods` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `encodeBasicAuth` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `parseBasicAuth` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `tryParseBasicAuth` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `BasicAuth` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `checkRedirectUriPattern` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `isRedirectUriPattern` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `matchRedirectUri` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `IsPublicSuffix` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `RedirectUriPatternRule` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `RedirectUriPatternViolation` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |

## `@udibo/oauth2/server/resource`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `BEARER_TOKEN` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `DPOP_TOKEN` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `ResourceServerServices` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `ResourceServerContext` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `ResourceServerOptions` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `AuthenticatedContext` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `ResourceServerConstructor` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `ResourceServer` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `CombinedTokenReader` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `CombinedTokenReaderOptions` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `IntrospectionTokenReader` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `IntrospectionTokenReaderOptions` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `JwksTokenReader` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `JwksTokenReaderOptions` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |
| `JwtAccessTokenClaims` | Planned | [#698](https://github.com/udibo/oauth2/issues/698) |

## `@udibo/oauth2/server/public-suffix`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `isPublicSuffix` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `publicSuffixListInfo` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |

## `@udibo/oauth2/client`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `BaseLoginOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `BaseOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `LoginRedirect` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `LogoutOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `LogoutRedirect` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OAuth2Client` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `SessionState` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `SIGNED_OUT` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `UserInfoClaims` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `BffClient` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `BffClientOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `BffEndpoints` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthorizationCallbackResult` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthorizationRedirect` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthorizedRequest` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthorizationServerEndpoints` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DeviceAuthorizationOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DirectClient` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DirectClientOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `ExchangeOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `RefreshExchangeOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `ExchangeResult` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `IntrospectionResult` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `LoginOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `PollDeviceTokenOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `PrivateNetworkRefusedError` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `VerifyIssuerOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `createDpopProof` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DpopKey` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DpopProofClaims` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `generateDpopKey` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DEFAULT_DISCOVERY_TTL_MS` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DiscoveryCache` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `DiscoveryCacheEntry` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `MemoryDiscoveryCache` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `MemoryDiscoveryCacheOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthenticatedEvent` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `ErrorEvent` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `LoggedOutEvent` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OAuth2ClientEvent` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OAuth2ClientEventListener` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `TokenRefreshedEvent` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthRequestRecord` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `AuthRequestStorage` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `MemoryAuthRequestStorage` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `MemoryAuthRequestStorageOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `MemoryRefreshTokenStorage` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `MemoryTokenStorage` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `RefreshTokenStorage` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `restoreAuthRequestRecord` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `restoreTokenBundle` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `StoredAuthRequestRecord` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `storedAuthRequestRecord` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `StoredTokenBundle` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `storedTokenBundle` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `TokenBundle` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `TokenStorage` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `isSecretPlaceholder` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `Secret` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `SECRET_PLACEHOLDER` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `SecretInput` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `checkPermissions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `CheckPermissionsOptions` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `CheckPermissionsResult` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `CheckResource` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `Authorization` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `authorizationFromClaims` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OrganizationContext` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OrganizationMatch` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OrganizationRequirement` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `isLocalOAuth2Error` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `isOAuth2Error` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `isUpstreamOAuth2Error` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `OAuth2Error` | Planned | [#699](https://github.com/udibo/oauth2/issues/699) |
| `IndexedDBRefreshTokenStorage` | Browser API | TypeScript |
| `IndexedDBRefreshTokenStorageOptions` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorage` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorageOptions` | Browser API | TypeScript |

## `@udibo/oauth2/identity`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `DEFAULT_PBKDF2_ITERATIONS` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `generateSalt` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `hashPassword` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `LEGACY_PBKDF2_ITERATIONS` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordCredential` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordHasher` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordHashParams` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordIdentityService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordIdentityServiceOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PBKDF2_SHA256` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `verifyPassword` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `classifyIdentifier` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `createIdentifierResolver` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentifierKind` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentifierLookups` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CreatedToken` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CreateTokenOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryTokenFlowStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `ResolvedToken` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TokenFlowRecord` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TokenFlowService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TokenFlowServiceOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TokenFlowStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TokenPurpose` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TokenStatus` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `buildResetUrl` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `buildSignInUrl` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `buildTokenUrl` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `buildUnlockUrl` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `buildVerificationUrl` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CodeDeliveryHook` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CodeDeliveryMessage` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DeliveryHook` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DeliveryHooks` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DeliveryMessage` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `createSignInLinkBinding` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `SIGN_IN_LINK_BINDING_PARAM` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `SignInLinkBinding` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `verifySignInLinkBinding` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `isRecentlyAuthenticated` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `ListableSessionService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RevocableSessionService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `SessionSummary` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `supportsSessionListing` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `ConsumeSignInLinkOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `ConsumeSignInLinkResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityRateLimiters` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityServiceOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityUser` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityUserStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `ReplaceCredentialBinding` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `UnlockAccountResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyEmailInput` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyEmailResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifySignInCodeResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `EmailOtpService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `EmailOtpServiceOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryOtpStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `OtpRecord` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `OtpStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RequestedOtp` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RequestOtpOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyOtpOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyOtpResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DefaultAccountLockout` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `AccountLockout` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `AccountLockoutOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `LockoutFailureResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `LockoutRecord` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `LockoutStatus` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `LockoutStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryLockoutStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryLockoutStoreOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityEvent` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityEventHook` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `SignInCodeFailureReason` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `SignInFailureReason` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityError` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityErrorCode` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityErrorOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `IdentityErrorStatus` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `identityErrorStatus` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `isIdentityError` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryRateLimitStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DefaultRateLimiter` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RateLimiter` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RateLimiterOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RateLimitResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RateLimitStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CaptchaOutcome` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CaptchaProvider` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CaptchaVerifyContext` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `CaptchaVerifyResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `verifyCaptcha` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyCaptchaOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `assertPasswordPolicy` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `checkPasswordPolicy` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordPolicy` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordPolicyResult` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `BreachedPasswordOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `breachedPasswordValidator` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |

## `@udibo/oauth2/identity/external`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ExternalAuthError` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthErrorCode` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `isExternalAuthError` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthorizationUrlInput` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthTransient` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalProfile` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalProfileInput` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalProvider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `restoreExternalAuthTransient` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `StoredExternalAuthTransient` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `storedExternalAuthTransient` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `DEFAULT_MAX_TRANSIENT_AGE_MS` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthFinishInput` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthFlow` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthFlowOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthStartInput` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `ExternalAuthStartResult` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `oidcProvider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `OidcProviderOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `AzpPolicy` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DEFAULT_DISCOVERY_TTL_MS` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DiscoveryCache` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `DiscoveryCacheEntry` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryDiscoveryCache` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryDiscoveryCacheOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `googleProvider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `GoogleProviderOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `githubProvider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `GithubProviderOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `OAuth2ProfileMapper` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `OAuth2ProfileMapping` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `oauth2Provider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `OAuth2ProviderOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `OAuth2TokenResult` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `discordProvider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `DiscordProviderOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `appleProvider` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `AppleProviderOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `APPLE_AUDIENCE` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `AppleClientSecretFactory` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `AppleClientSecretOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `createAppleClientSecretFactory` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `generateAppleClientSecret` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |

## `@udibo/oauth2/identity/mfa`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `buildOtpauthUri` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `decodeTotpSecret` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `GeneratedTotpSecret` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `generateTotpCode` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `GenerateTotpCodeOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `generateTotpSecret` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `OtpauthUriOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TotpAlgorithm` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `TotpVerification` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `verifyTotpCode` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyTotpCodeOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `GeneratedRecoveryCodes` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `generateRecoveryCodes` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `GenerateRecoveryCodesOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `hashRecoveryCode` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `normalizeRecoveryCode` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RECOVERY_CODE_LENGTH` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `RecoveryCodeVerification` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `verifyRecoveryCode` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `VerifyRecoveryCodeOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MemoryMfaStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaEnrollmentConfirmation` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaEnrollmentStart` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaEnrollmentStatus` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaService` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaServiceOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaStore` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaTotpOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaTotpRecord` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaVerification` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaVerifyFailureReason` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `MfaVerifyOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `StartEnrollmentOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |

## `@udibo/oauth2/identity/passkeys`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `DEFAULT_PASSKEY_ALGORITHMS` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `FinishPasskeyAuthenticationOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `FinishPasskeyRegistrationOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `MemoryPasskeyChallengeStore` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `MemoryPasskeyStore` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `Passkey` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PASSKEY_AMR` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyAddResult` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyAlgorithm` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyAuthenticationOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyAuthenticationResponse` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyCeremony` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyChallenge` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyChallengeStore` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyRegistration` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyRegistrationFailureReason` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyRegistrationOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyRegistrationResponse` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyRelyingParty` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyService` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyServiceOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyStore` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyUse` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyUser` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyUserVerification` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyVerification` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `PasskeyVerifyFailureReason` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `StartPasskeyAuthenticationOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |
| `StartPasskeyRegistrationOptions` | Planned | [#704](https://github.com/udibo/oauth2/issues/704) |

## `@udibo/oauth2/identity/migration`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `LegacyPasswordVerifier` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PasswordNotCheckedError` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `findLegacyVerifier` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `verifyLegacyPassword` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `PhcHash` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `parsePhc` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `Pbkdf2VerifierOptions` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |
| `pbkdf2Verifier` | Planned | [#703](https://github.com/udibo/oauth2/issues/703) |

## `@udibo/oauth2/hono/resource-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `HonoResourceServerConstructor` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoResourceServer` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoResourceServerVariables` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `OAUTH2_CONTEXT_KEY` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |

## `@udibo/oauth2/hono/authorization-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `HonoAuthenticateUserFn` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoHandleConsentFn` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoRoutesOptions` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoAuthorizeHandlerOptions` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoAuthorizationServerConstructor` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoAuthorizationServer` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |

## `@udibo/oauth2/hono/bff`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `BackchannelLogoutSubject` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `BffCallbackError` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBff` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffBackchannelOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffCookieOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffCsrfOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffPaths` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffResourceServer` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `SessionCookieTooLargeError` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `AuthRequestCookieOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `AuthRequestStorageFactory` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `EncryptedCookieAuthRequestStorage` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `encryptedCookieAuthRequestStorage` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `EncryptedCookieAuthRequestStorageOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `MemoryAuthRequestStorageFactory` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `DEFAULT_PROXY_FORWARD_HEADERS` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `HonoBffProxyOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `BackchannelLogoutStore` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `BoundedSessionStore` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `DEFAULT_SESSION_MAX_AGE_MS` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `EncryptedCookieSessionStore` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `EncryptedCookieSessionStoreOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `MemorySessionStore` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `MemorySessionStoreOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `RefreshLease` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `RefreshLockStore` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `restoreSessionData` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `SessionData` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `SessionStore` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `sessionStoreMaxAgeMs` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `StoredSessionData` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `storedSessionData` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `supportsBackchannelLogout` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |

## `@udibo/oauth2/hono/bff/testing`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `CreateTestSessionOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `createTestSession` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `CreateAuthenticatedTestSessionOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `createAuthenticatedTestSession` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `forceTokenExpiry` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `readTestSession` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `SessionStoreContractOptions` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |
| `runSessionStoreContractTests` | Planned | [#705](https://github.com/udibo/oauth2/issues/705) |

## `@udibo/oauth2/hono/identity`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `HonoIdentityPaths` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoIdentityCsrfOptions` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `HonoIdentityOptions` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `honoIdentityRoutes` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |

## `@udibo/oauth2/hono/log`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `redactedRequestTarget` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `requestLogger` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |

## `@udibo/oauth2/express/resource-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ExpressResourceServerConstructor` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressResourceServer` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressMiddleware` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressNextFunction` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressRequestLike` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressResponseLike` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `OAUTH2_CONTEXT_KEY` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |

## `@udibo/oauth2/express/authorization-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ExpressAuthenticateUserFn` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressHandleConsentFn` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressRoutesOptions` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressAuthorizeHandlerOptions` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressAuthorizationServerConstructor` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressAuthorizationServer` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressMiddleware` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressNextFunction` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressRequestLike` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |
| `ExpressResponseLike` | Planned: ASGI, FastAPI, Django and Flask adapters | [#706](https://github.com/udibo/oauth2/issues/706) |

## `@udibo/oauth2/react`

| TypeScript export | Python API | Status |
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

| TypeScript export | Python API | Status |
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

| TypeScript export | Python API | Status |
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

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ManualClock` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryAuthorizationCodeService` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryAuthorizationCodeServiceOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryClientService` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryClientServiceOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryDeviceAuthorizationService` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryDeviceAuthorizationServiceOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryTokenStore` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryTokenStoreOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryUserService` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryUserServiceOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryUserShape` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `createMemoryAuthorizationServer` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `CreateMemoryAuthorizationServerOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryAuthorizationServerClientSeed` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryAuthorizationServerGrants` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryAuthorizationServerHarness` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `MemoryAuthorizationServerUserSeed` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `createFakeTenant` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenant` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantClient` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantGrant` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantLinkedAccount` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantMachinePermission` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantMembership` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantOrganization` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantOrganizationRole` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantSignIn` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantSubject` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantTokenRequest` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `FakeTenantUser` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `TestPasskeyAlgorithm` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `TestPasskeyAuthenticateOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `TestPasskeyAuthenticator` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `TestPasskeyAuthenticatorOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `TestPasskeyCredential` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |
| `TestPasskeyRegisterOptions` | Planned | [#708](https://github.com/udibo/oauth2/issues/708) |

## `@udibo/oauth2/testing/contract`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `runUserServiceContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `UserServiceContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ClientServiceContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runClientServiceContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ContractTokenStore` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenGeneratorContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenPolicyContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenGeneratorContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenPolicyContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenExchangeContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenExchangeContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DpopReplayStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DpopTokenStorageContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runDpopReplayStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runDpopTokenStorageContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `RotationTokenStore` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenRotationContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenRotationBarriers` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenRotationContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenRotationContractServices` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `CodeExchangeBarriers` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `CodeExchangeContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `CodeExchangeContractServices` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runCodeExchangeContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceCodeExchangeBarriers` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceCodeExchangeContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceCodeExchangeContractServices` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runDeviceCodeExchangeContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenReaderContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenReaderContractFixture` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenReaderContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthorizationCodeServiceContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runAuthorizationCodeServiceContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DeviceAuthorizationServiceContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runDeviceAuthorizationServiceContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `MfaStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runMfaStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `PasskeyChallengeStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `PasskeyStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runPasskeyChallengeStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runPasskeyStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTokenFlowStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TokenFlowStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `OtpStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runOtpStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `RateLimitStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runRateLimitStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `LockoutStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runLockoutStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `AuthRequestStorageContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runAuthRequestStorageContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `DiscoveryCacheContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runDiscoveryCacheContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runTenantContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractClient` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractFixture` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractMachineClientOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractMachinePermission` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractProfile` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractSignInOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `TenantContractTokens` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `IdentityUserContractProfile` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `IdentityUserStoreContractFixture` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `IdentityUserStoreContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runIdentityUserStoreContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `IdentitySessionContractState` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ListableSessionServiceContractFixture` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `ListableSessionServiceContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `RevocableSessionServiceContractFixture` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `RevocableSessionServiceContractOptions` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runListableSessionServiceContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |
| `runRevocableSessionServiceContractTests` | Planned | [#696](https://github.com/udibo/oauth2/issues/696) |

## `@udibo/oauth2/crypto`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `timingSafeEqualString` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `base64urlEncode` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `base64urlDecode` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `randomToken` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `deriveSealKey` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `seal` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `unseal` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `sealJson` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `unsealJson` | Planned | [#695](https://github.com/udibo/oauth2/issues/695) |
| `sha256Hash` | Planned | [#700](https://github.com/udibo/oauth2/issues/700) |
| `toArrayBuffer` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |

## `@udibo/oauth2/clock`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `Clock` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `systemClock` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `epochSeconds` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |

## `@udibo/oauth2/url`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `DEFAULT_MAX_RETURN_TO_LENGTH` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `SafeReturnToOptions` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `safeReturnTo` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `LoginContinuationOptions` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
| `loginContinuation` | Planned | [#694](https://github.com/udibo/oauth2/issues/694) |
