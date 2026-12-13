# TypeScript to Ruby exports

Regenerate with `node scripts/export-map.ts`. Pending exports are tracked in [#711](https://github.com/udibo/oauth2/issues/711).

| Entry | TypeScript | Ruby |
| --- | --- | --- |
| `@udibo/oauth2/server` | `AccessTokenFormat` | Pending |
| `@udibo/oauth2/server` | `ClientCredentials` | Pending |
| `@udibo/oauth2/server` | `Client` | Pending |
| `@udibo/oauth2/server` | `AuthorizeAuthenticationRequest` | Pending |
| `@udibo/oauth2/server` | `AuthenticationContext` | Pending |
| `@udibo/oauth2/server` | `AuthenticationRequest` | Pending |
| `@udibo/oauth2/server` | `ActorClaim` | Pending |
| `@udibo/oauth2/server` | `IntrospectionResponse` | Pending |
| `@udibo/oauth2/server` | `RefreshToken` | `Udibo::OAuth2::RefreshToken` |
| `@udibo/oauth2/server` | `Token` | `Udibo::OAuth2::Token` |
| `@udibo/oauth2/server` | `TokenConfirmation` | Pending |
| `@udibo/oauth2/server` | `TokenResponse` | Pending |
| `@udibo/oauth2/server` | `User` | Pending |
| `@udibo/oauth2/server` | `OAuth2Types` | Pending |
| `@udibo/oauth2/server` | `Scope` | `Udibo::OAuth2::Scope` |
| `@udibo/oauth2/server` | `ScopeSyntaxError` | Pending |
| `@udibo/oauth2/server` | `isSecretPlaceholder` | Pending |
| `@udibo/oauth2/server` | `Secret` | `Udibo::OAuth2::Secret` |
| `@udibo/oauth2/server` | `SECRET_PLACEHOLDER` | Pending |
| `@udibo/oauth2/server` | `SecretInput` | Pending |
| `@udibo/oauth2/server` | `Authorization` | Pending |
| `@udibo/oauth2/server` | `authorizationFromClaims` | Pending |
| `@udibo/oauth2/server` | `AuthorizationFailure` | Pending |
| `@udibo/oauth2/server` | `AuthorizationInit` | Pending |
| `@udibo/oauth2/server` | `OrganizationContext` | Pending |
| `@udibo/oauth2/server` | `OrganizationMatch` | Pending |
| `@udibo/oauth2/server` | `OrganizationRequirement` | Pending |
| `@udibo/oauth2/server` | `RequireConditions` | Pending |
| `@udibo/oauth2/server` | `AccessDeniedError` | Pending |
| `@udibo/oauth2/server` | `AccountSelectionRequiredError` | Pending |
| `@udibo/oauth2/server` | `AuthorizationPendingError` | Pending |
| `@udibo/oauth2/server` | `ConsentRequiredError` | Pending |
| `@udibo/oauth2/server` | `ExpiredTokenError` | Pending |
| `@udibo/oauth2/server` | `InsufficientPermissionsError` | Pending |
| `@udibo/oauth2/server` | `InsufficientScopeError` | Pending |
| `@udibo/oauth2/server` | `InteractionRequiredError` | Pending |
| `@udibo/oauth2/server` | `InvalidClientError` | Pending |
| `@udibo/oauth2/server` | `InvalidDpopProofError` | Pending |
| `@udibo/oauth2/server` | `InvalidGrantError` | Pending |
| `@udibo/oauth2/server` | `InvalidRequestError` | Pending |
| `@udibo/oauth2/server` | `InvalidScopeError` | Pending |
| `@udibo/oauth2/server` | `InvalidTokenError` | Pending |
| `@udibo/oauth2/server` | `InvalidTargetError` | Pending |
| `@udibo/oauth2/server` | `isLocalOAuth2Error` | Pending |
| `@udibo/oauth2/server` | `isOAuth2Error` | Pending |
| `@udibo/oauth2/server` | `isUpstreamOAuth2Error` | Pending |
| `@udibo/oauth2/server` | `LoginRequiredError` | Pending |
| `@udibo/oauth2/server` | `OAuth2Error` | `Udibo::OAuth2::Error` |
| `@udibo/oauth2/server` | `RequestNotSupportedError` | Pending |
| `@udibo/oauth2/server` | `RequestUriNotSupportedError` | Pending |
| `@udibo/oauth2/server` | `ServerError` | Pending |
| `@udibo/oauth2/server` | `SlowDownError` | Pending |
| `@udibo/oauth2/server` | `TemporarilyUnavailableError` | Pending |
| `@udibo/oauth2/server` | `toOAuth2Error` | `Udibo::OAuth2::Error.at_boundary` |
| `@udibo/oauth2/server` | `UnauthorizedClientError` | Pending |
| `@udibo/oauth2/server` | `UnsupportedGrantTypeError` | Pending |
| `@udibo/oauth2/server` | `UnsupportedResponseTypeError` | Pending |
| `@udibo/oauth2/server` | `UnsupportedTokenTypeError` | Pending |
| `@udibo/oauth2/server` | `UseDpopNonceError` | Pending |
| `@udibo/oauth2/server` | `OAuth2ErrorClass` | Pending |
| `@udibo/oauth2/server` | `OAuth2ErrorOptions` | Pending |
| `@udibo/oauth2/server` | `OAuth2ProblemDetailsExtensions` | Pending |
| `@udibo/oauth2/server` | `AuthenticationOutcome` | Pending |
| `@udibo/oauth2/server` | `satisfiesAuthenticationRequest` | Pending |
| `@udibo/oauth2/server` | `TokenReader` | `Udibo::OAuth2::TokenReader` |
| `@udibo/oauth2/server` | `DPOP_SIGNING_ALGORITHMS` | Pending |
| `@udibo/oauth2/server` | `MemoryDpopReplayStore` | `Udibo::OAuth2::MemoryDpopReplayStore` |
| `@udibo/oauth2/server` | `verifyDpopProof` | `Udibo::OAuth2::DpopVerifier` |
| `@udibo/oauth2/server` | `DpopNonceOptions` | Pending |
| `@udibo/oauth2/server` | `DpopOptions` | Pending |
| `@udibo/oauth2/server` | `DpopProof` | Pending |
| `@udibo/oauth2/server` | `DpopProofTarget` | Pending |
| `@udibo/oauth2/server` | `DpopReplayStore` | `Udibo::OAuth2::DpopReplayStore` |
| `@udibo/oauth2/server` | `checkRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.check_pattern` |
| `@udibo/oauth2/server` | `isRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.pattern?` |
| `@udibo/oauth2/server` | `matchRedirectUri` | `Udibo::OAuth2::RedirectUri.match` |
| `@udibo/oauth2/server` | `IsPublicSuffix` | Pending |
| `@udibo/oauth2/server` | `RedirectUriPatternRule` | Pending |
| `@udibo/oauth2/server` | `RedirectUriPatternViolation` | Pending |
| `@udibo/oauth2/server/authorization` | `EndSessionContext` | Pending |
| `@udibo/oauth2/server/authorization` | `EndSessionResult` | Pending |
| `@udibo/oauth2/server/authorization` | `EndSessionFn` | Pending |
| `@udibo/oauth2/server/authorization` | `UncheckedServices` | Pending |
| `@udibo/oauth2/server/authorization` | `ServedBy` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerGrants` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerServices` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerContext` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `RotatedOutRevocationEvent` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizeAuthenticationRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthenticateUserFn` | Pending |
| `@udibo/oauth2/server/authorization` | `HandleConsentFn` | Pending |
| `@udibo/oauth2/server/authorization` | `ResolvedEndpoints` | Pending |
| `@udibo/oauth2/server/authorization` | `EndpointKey` | Pending |
| `@udibo/oauth2/server/authorization` | `BUILT_IN_GRANT_TYPES` | Pending |
| `@udibo/oauth2/server/authorization` | `isGrantType` | Pending |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_PATHS` | Pending |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_METHODS` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerConstructor` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationServer` | `Udibo::OAuth2::AuthorizationServer` |
| `@udibo/oauth2/server/authorization` | `localAuthServerFetch` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthenticatedClient` | Pending |
| `@udibo/oauth2/server/authorization` | `authenticateRequestClient` | Pending |
| `@udibo/oauth2/server/authorization` | `ClientAuthenticationMethod` | Pending |
| `@udibo/oauth2/server/authorization` | `acceptScope` | Pending |
| `@udibo/oauth2/server/authorization` | `bindingExtensions` | Pending |
| `@udibo/oauth2/server/authorization` | `capAtFamilyExpiry` | Pending |
| `@udibo/oauth2/server/authorization` | `generateToken` | Pending |
| `@udibo/oauth2/server/authorization` | `GenerateTokenRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `Grant` | Pending |
| `@udibo/oauth2/server/authorization` | `GrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `GrantServiceRequirements` | Pending |
| `@udibo/oauth2/server/authorization` | `grantServiceRequirements` | Pending |
| `@udibo/oauth2/server/authorization` | `GrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `GrantSettings` | Pending |
| `@udibo/oauth2/server/authorization` | `grantSettings` | Pending |
| `@udibo/oauth2/server/authorization` | `parseScope` | `Udibo::OAuth2::Scope.parse` |
| `@udibo/oauth2/server/authorization` | `saveIssuedToken` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenRequestBinding` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrant` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `CodeReuseEvent` | Pending |
| `@udibo/oauth2/server/authorization` | `GenerateAuthorizationCodeOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrant` | Pending |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `checkClientTokenSizes` | Pending |
| `@udibo/oauth2/server/authorization` | `CheckClientTokenSizesOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `ClientTokenSizes` | Pending |
| `@udibo/oauth2/server/authorization` | `jwtTokenGenerator` | Pending |
| `@udibo/oauth2/server/authorization` | `JwtTokenGeneratorOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | Pending |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ID_TOKEN_BYTES` | Pending |
| `@udibo/oauth2/server/authorization` | `exportSigningKeyJwk` | Pending |
| `@udibo/oauth2/server/authorization` | `GenerateSigningKeyOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `generateSigningKey` | `Udibo::OAuth2::SigningKey.generate` |
| `@udibo/oauth2/server/authorization` | `importSigningKeyJwk` | `Udibo::OAuth2::SigningKey.new` |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProvider` | Pending |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProviderOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `SIGNING_ALGORITHMS` | Pending |
| `@udibo/oauth2/server/authorization` | `SigningAlgorithm` | Pending |
| `@udibo/oauth2/server/authorization` | `SigningKey` | `Udibo::OAuth2::SigningKey` |
| `@udibo/oauth2/server/authorization` | `SigningKeyProvider` | Pending |
| `@udibo/oauth2/server/authorization` | `signJwt` | `Udibo::OAuth2::Jwt.sign` |
| `@udibo/oauth2/server/authorization` | `StaticSigningKeyProvider` | Pending |
| `@udibo/oauth2/server/authorization` | `JwtAccessTokenClient` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenSize` | Pending |
| `@udibo/oauth2/server/authorization` | `verifyJwt` | `Udibo::OAuth2::Jwt.verify` |
| `@udibo/oauth2/server/authorization` | `VerifyJwtOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrant` | Pending |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenReuseEvent` | Pending |
| `@udibo/oauth2/server/authorization` | `PasswordGrant` | Pending |
| `@udibo/oauth2/server/authorization` | `PasswordGrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `PasswordGrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrant` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrant` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenExchangeContext` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenExchangeEvent` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantServices` | Pending |
| `@udibo/oauth2/server/authorization` | `AccessTokenExtensions` | Pending |
| `@udibo/oauth2/server/authorization` | `AccessTokenRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeTokenStore` | `Udibo::OAuth2::AuthorizationCodeTokenStore` |
| `@udibo/oauth2/server/authorization` | `CodeExchange` | `Udibo::OAuth2::CodeExchange` |
| `@udibo/oauth2/server/authorization` | `defaultTokenPolicy` | `Udibo::OAuth2::TokenPolicy.new` |
| `@udibo/oauth2/server/authorization` | `DefaultTokenPolicyOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceCodeTokenStore` | `Udibo::OAuth2::DeviceCodeTokenStore` |
| `@udibo/oauth2/server/authorization` | `opaqueTokenGenerator` | `Udibo::OAuth2::TokenGenerator.new` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `RefreshTokenStore` | `Udibo::OAuth2::RefreshTokenStore` |
| `@udibo/oauth2/server/authorization` | `ResourcePolicy` | Pending |
| `@udibo/oauth2/server/authorization` | `ResourcePolicyContext` | Pending |
| `@udibo/oauth2/server/authorization` | `ScopeDecision` | Pending |
| `@udibo/oauth2/server/authorization` | `TokenGenerator` | `Udibo::OAuth2::TokenGenerator` |
| `@udibo/oauth2/server/authorization` | `TokenPolicy` | `Udibo::OAuth2::TokenPolicy` |
| `@udibo/oauth2/server/authorization` | `TokenStore` | `Udibo::OAuth2::TokenStore` |
| `@udibo/oauth2/server/authorization` | `TokenTypeHint` | Pending |
| `@udibo/oauth2/server/authorization` | `ClientService` | `Udibo::OAuth2::ClientService` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaults` | `Udibo::OAuth2::AuthorizationCodeService` |
| `@udibo/oauth2/server/authorization` | `authorizationCodeServiceDefaults` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaultsOptions` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeService` | `Udibo::OAuth2::AuthorizationCodeService` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationKey` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationService` | `Udibo::OAuth2::DeviceAuthorizationService` |
| `@udibo/oauth2/server/authorization` | `deviceAuthorizationKey` | Pending |
| `@udibo/oauth2/server/authorization` | `UserService` | `Udibo::OAuth2::UserService` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCode` | `Udibo::OAuth2::AuthorizationCode` |
| `@udibo/oauth2/server/authorization` | `AuthorizeParameters` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthenticationRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `AuthenticationOutcome` | Pending |
| `@udibo/oauth2/server/authorization` | `satisfiesAuthenticationRequest` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorization` | `Udibo::OAuth2::DeviceAuthorization` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerMetadata` | Pending |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationResponse` | Pending |
| `@udibo/oauth2/server/authorization` | `ErrorResponse` | Pending |
| `@udibo/oauth2/server/authorization` | `OAuth2ErrorCode` | Pending |
| `@udibo/oauth2/server/authorization` | `challengeMethods` | Pending |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MAX_LENGTH` | Pending |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MIN_LENGTH` | Pending |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_PATTERN` | Pending |
| `@udibo/oauth2/server/authorization` | `generateCodeChallenge` | Pending |
| `@udibo/oauth2/server/authorization` | `generateCodeVerifier` | Pending |
| `@udibo/oauth2/server/authorization` | `generateState` | Pending |
| `@udibo/oauth2/server/authorization` | `getChallengeMethod` | Pending |
| `@udibo/oauth2/server/authorization` | `validateCodeChallenge` | Pending |
| `@udibo/oauth2/server/authorization` | `validateCodeVerifier` | `Udibo::OAuth2::Crypto.valid_verifier?` |
| `@udibo/oauth2/server/authorization` | `verifyCodeChallenge` | Pending |
| `@udibo/oauth2/server/authorization` | `ChallengeMethod` | Pending |
| `@udibo/oauth2/server/authorization` | `ChallengeMethods` | Pending |
| `@udibo/oauth2/server/authorization` | `encodeBasicAuth` | `Udibo::OAuth2::Basic.encode` |
| `@udibo/oauth2/server/authorization` | `parseBasicAuth` | `Udibo::OAuth2::Basic.parse` |
| `@udibo/oauth2/server/authorization` | `tryParseBasicAuth` | Pending |
| `@udibo/oauth2/server/authorization` | `BasicAuth` | Pending |
| `@udibo/oauth2/server/authorization` | `checkRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.check_pattern` |
| `@udibo/oauth2/server/authorization` | `isRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.pattern?` |
| `@udibo/oauth2/server/authorization` | `matchRedirectUri` | `Udibo::OAuth2::RedirectUri.match` |
| `@udibo/oauth2/server/authorization` | `IsPublicSuffix` | Pending |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternRule` | Pending |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternViolation` | Pending |
| `@udibo/oauth2/server/resource` | `BEARER_TOKEN` | Pending |
| `@udibo/oauth2/server/resource` | `DPOP_TOKEN` | Pending |
| `@udibo/oauth2/server/resource` | `ResourceServerServices` | Pending |
| `@udibo/oauth2/server/resource` | `ResourceServerContext` | Pending |
| `@udibo/oauth2/server/resource` | `ResourceServerOptions` | Pending |
| `@udibo/oauth2/server/resource` | `AuthenticatedContext` | Pending |
| `@udibo/oauth2/server/resource` | `ResourceServerConstructor` | Pending |
| `@udibo/oauth2/server/resource` | `ResourceServer` | `Udibo::OAuth2::ResourceServer` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReader` | `Udibo::OAuth2::CombinedTokenReader` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReaderOptions` | Pending |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReader` | `Udibo::OAuth2::IntrospectionTokenReader` |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReaderOptions` | Pending |
| `@udibo/oauth2/server/resource` | `JwksTokenReader` | `Udibo::OAuth2::JwksTokenReader` |
| `@udibo/oauth2/server/resource` | `JwksTokenReaderOptions` | Pending |
| `@udibo/oauth2/server/resource` | `JwtAccessTokenClaims` | Pending |
| `@udibo/oauth2/server/public-suffix` | `isPublicSuffix` | `Udibo::OAuth2::PublicSuffix.public_suffix?` |
| `@udibo/oauth2/server/public-suffix` | `publicSuffixListInfo` | `Udibo::OAuth2::PublicSuffix.info` |
| `@udibo/oauth2/client` | `BaseLoginOptions` | Pending |
| `@udibo/oauth2/client` | `BaseOptions` | Pending |
| `@udibo/oauth2/client` | `LoginRedirect` | Pending |
| `@udibo/oauth2/client` | `LogoutOptions` | Pending |
| `@udibo/oauth2/client` | `LogoutRedirect` | Pending |
| `@udibo/oauth2/client` | `OAuth2Client` | Pending |
| `@udibo/oauth2/client` | `SessionState` | Pending |
| `@udibo/oauth2/client` | `SIGNED_OUT` | Pending |
| `@udibo/oauth2/client` | `UserInfoClaims` | Pending |
| `@udibo/oauth2/client` | `BffClient` | Pending |
| `@udibo/oauth2/client` | `BffClientOptions` | Pending |
| `@udibo/oauth2/client` | `BffEndpoints` | Pending |
| `@udibo/oauth2/client` | `AuthorizationCallbackResult` | Pending |
| `@udibo/oauth2/client` | `AuthorizationRedirect` | Pending |
| `@udibo/oauth2/client` | `AuthorizedRequest` | Pending |
| `@udibo/oauth2/client` | `AuthorizationServerEndpoints` | Pending |
| `@udibo/oauth2/client` | `DeviceAuthorizationOptions` | Pending |
| `@udibo/oauth2/client` | `DirectClient` | `Udibo::OAuth2::DirectClient` |
| `@udibo/oauth2/client` | `DirectClientOptions` | Pending |
| `@udibo/oauth2/client` | `ExchangeOptions` | Pending |
| `@udibo/oauth2/client` | `RefreshExchangeOptions` | Pending |
| `@udibo/oauth2/client` | `ExchangeResult` | Pending |
| `@udibo/oauth2/client` | `IntrospectionResult` | Pending |
| `@udibo/oauth2/client` | `LoginOptions` | Pending |
| `@udibo/oauth2/client` | `LogoutTokenSubject` | Pending |
| `@udibo/oauth2/client` | `PollDeviceTokenOptions` | Pending |
| `@udibo/oauth2/client` | `PrivateNetworkRefusedError` | Pending |
| `@udibo/oauth2/client` | `VerifyIssuerOptions` | Pending |
| `@udibo/oauth2/client` | `createDpopProof` | Pending |
| `@udibo/oauth2/client` | `DpopKey` | Pending |
| `@udibo/oauth2/client` | `DpopProofClaims` | Pending |
| `@udibo/oauth2/client` | `generateDpopKey` | Pending |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Pending |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_TTL_MS` | Pending |
| `@udibo/oauth2/client` | `DiscoveryCache` | `Udibo::OAuth2::DiscoveryCache` |
| `@udibo/oauth2/client` | `DiscoveryCacheEntry` | `Udibo::OAuth2::DiscoveryCacheEntry` |
| `@udibo/oauth2/client` | `MemoryDiscoveryCache` | `Udibo::OAuth2::MemoryDiscoveryCache` |
| `@udibo/oauth2/client` | `MemoryDiscoveryCacheOptions` | Pending |
| `@udibo/oauth2/client` | `AuthenticatedEvent` | Pending |
| `@udibo/oauth2/client` | `ErrorEvent` | Pending |
| `@udibo/oauth2/client` | `LoggedOutEvent` | Pending |
| `@udibo/oauth2/client` | `OAuth2ClientEvent` | Pending |
| `@udibo/oauth2/client` | `OAuth2ClientEventListener` | Pending |
| `@udibo/oauth2/client` | `TokenRefreshedEvent` | Pending |
| `@udibo/oauth2/client` | `AuthRequestRecord` | Pending |
| `@udibo/oauth2/client` | `AuthRequestStorage` | Pending |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorage` | `Udibo::OAuth2::MemoryAuthRequestStorage` |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorageOptions` | Pending |
| `@udibo/oauth2/client` | `MemoryRefreshTokenStorage` | Pending |
| `@udibo/oauth2/client` | `MemoryTokenStorage` | Pending |
| `@udibo/oauth2/client` | `RefreshTokenStorage` | Pending |
| `@udibo/oauth2/client` | `restoreAuthRequestRecord` | Pending |
| `@udibo/oauth2/client` | `restoreTokenBundle` | Pending |
| `@udibo/oauth2/client` | `StoredAuthRequestRecord` | Pending |
| `@udibo/oauth2/client` | `storedAuthRequestRecord` | Pending |
| `@udibo/oauth2/client` | `StoredTokenBundle` | Pending |
| `@udibo/oauth2/client` | `storedTokenBundle` | Pending |
| `@udibo/oauth2/client` | `TokenBundle` | Pending |
| `@udibo/oauth2/client` | `TokenStorage` | Pending |
| `@udibo/oauth2/client` | `isSecretPlaceholder` | Pending |
| `@udibo/oauth2/client` | `Secret` | `Udibo::OAuth2::Secret` |
| `@udibo/oauth2/client` | `SECRET_PLACEHOLDER` | Pending |
| `@udibo/oauth2/client` | `SecretInput` | Pending |
| `@udibo/oauth2/client` | `checkPermissions` | `Udibo::OAuth2.check_permissions` |
| `@udibo/oauth2/client` | `CheckPermissionsOptions` | Pending |
| `@udibo/oauth2/client` | `CheckPermissionsResult` | Pending |
| `@udibo/oauth2/client` | `CheckResource` | Pending |
| `@udibo/oauth2/client` | `Authorization` | Pending |
| `@udibo/oauth2/client` | `authorizationFromClaims` | Pending |
| `@udibo/oauth2/client` | `OrganizationContext` | Pending |
| `@udibo/oauth2/client` | `OrganizationMatch` | Pending |
| `@udibo/oauth2/client` | `OrganizationRequirement` | Pending |
| `@udibo/oauth2/client` | `isLocalOAuth2Error` | Pending |
| `@udibo/oauth2/client` | `isOAuth2Error` | Pending |
| `@udibo/oauth2/client` | `isUpstreamOAuth2Error` | Pending |
| `@udibo/oauth2/client` | `OAuth2Error` | `Udibo::OAuth2::Error` |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorage` | Pending |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorageOptions` | Pending |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorage` | Pending |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorageOptions` | Pending |
| `@udibo/oauth2/identity` | `DEFAULT_PBKDF2_ITERATIONS` | Pending |
| `@udibo/oauth2/identity` | `generateSalt` | Pending |
| `@udibo/oauth2/identity` | `hashPassword` | `Udibo::OAuth2::Identity::PasswordHasher` |
| `@udibo/oauth2/identity` | `LEGACY_PBKDF2_ITERATIONS` | Pending |
| `@udibo/oauth2/identity` | `PasswordCredential` | `Udibo::OAuth2::Identity::PasswordCredential` |
| `@udibo/oauth2/identity` | `PasswordHasher` | `Udibo::OAuth2::Identity::PasswordHasher` |
| `@udibo/oauth2/identity` | `PasswordHashParams` | Pending |
| `@udibo/oauth2/identity` | `PasswordIdentityService` | Pending |
| `@udibo/oauth2/identity` | `PasswordIdentityServiceOptions` | Pending |
| `@udibo/oauth2/identity` | `PBKDF2_SHA256` | Pending |
| `@udibo/oauth2/identity` | `verifyPassword` | `Udibo::OAuth2::Identity::PasswordHasher` |
| `@udibo/oauth2/identity` | `classifyIdentifier` | Pending |
| `@udibo/oauth2/identity` | `createIdentifierResolver` | Pending |
| `@udibo/oauth2/identity` | `IdentifierKind` | Pending |
| `@udibo/oauth2/identity` | `IdentifierLookups` | Pending |
| `@udibo/oauth2/identity` | `CreatedToken` | Pending |
| `@udibo/oauth2/identity` | `CreateTokenOptions` | Pending |
| `@udibo/oauth2/identity` | `MemoryTokenFlowStore` | `Udibo::OAuth2::Identity::MemoryTokenFlowStore` |
| `@udibo/oauth2/identity` | `ResolvedToken` | Pending |
| `@udibo/oauth2/identity` | `TokenFlowRecord` | Pending |
| `@udibo/oauth2/identity` | `TokenFlowService` | Pending |
| `@udibo/oauth2/identity` | `TokenFlowServiceOptions` | Pending |
| `@udibo/oauth2/identity` | `TokenFlowStore` | Pending |
| `@udibo/oauth2/identity` | `TokenPurpose` | Pending |
| `@udibo/oauth2/identity` | `TokenStatus` | Pending |
| `@udibo/oauth2/identity` | `buildResetUrl` | Pending |
| `@udibo/oauth2/identity` | `buildSignInUrl` | Pending |
| `@udibo/oauth2/identity` | `buildTokenUrl` | Pending |
| `@udibo/oauth2/identity` | `buildUnlockUrl` | Pending |
| `@udibo/oauth2/identity` | `buildVerificationUrl` | Pending |
| `@udibo/oauth2/identity` | `CodeDeliveryHook` | Pending |
| `@udibo/oauth2/identity` | `CodeDeliveryMessage` | Pending |
| `@udibo/oauth2/identity` | `DeliveryHook` | Pending |
| `@udibo/oauth2/identity` | `DeliveryHooks` | Pending |
| `@udibo/oauth2/identity` | `DeliveryMessage` | Pending |
| `@udibo/oauth2/identity` | `createSignInLinkBinding` | Pending |
| `@udibo/oauth2/identity` | `SIGN_IN_LINK_BINDING_PARAM` | Pending |
| `@udibo/oauth2/identity` | `SignInLinkBinding` | Pending |
| `@udibo/oauth2/identity` | `verifySignInLinkBinding` | Pending |
| `@udibo/oauth2/identity` | `isRecentlyAuthenticated` | Pending |
| `@udibo/oauth2/identity` | `ListableSessionService` | Pending |
| `@udibo/oauth2/identity` | `RevocableSessionService` | Pending |
| `@udibo/oauth2/identity` | `SessionSummary` | Pending |
| `@udibo/oauth2/identity` | `supportsSessionListing` | Pending |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkOptions` | Pending |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkResult` | Pending |
| `@udibo/oauth2/identity` | `IdentityRateLimiters` | Pending |
| `@udibo/oauth2/identity` | `IdentityService` | `Udibo::OAuth2::Identity::MailService` |
| `@udibo/oauth2/identity` | `IdentityServiceOptions` | Pending |
| `@udibo/oauth2/identity` | `IdentityUser` | Pending |
| `@udibo/oauth2/identity` | `IdentityUserStore` | Pending |
| `@udibo/oauth2/identity` | `ReplaceCredentialBinding` | Pending |
| `@udibo/oauth2/identity` | `UnlockAccountResult` | Pending |
| `@udibo/oauth2/identity` | `VerifyEmailInput` | Pending |
| `@udibo/oauth2/identity` | `VerifyEmailResult` | Pending |
| `@udibo/oauth2/identity` | `VerifySignInCodeResult` | Pending |
| `@udibo/oauth2/identity` | `EmailOtpService` | Pending |
| `@udibo/oauth2/identity` | `EmailOtpServiceOptions` | Pending |
| `@udibo/oauth2/identity` | `MemoryOtpStore` | `Udibo::OAuth2::Identity::MemoryOtpStore` |
| `@udibo/oauth2/identity` | `OtpRecord` | Pending |
| `@udibo/oauth2/identity` | `OtpStore` | Pending |
| `@udibo/oauth2/identity` | `RequestedOtp` | Pending |
| `@udibo/oauth2/identity` | `RequestOtpOptions` | Pending |
| `@udibo/oauth2/identity` | `VerifyOtpOptions` | Pending |
| `@udibo/oauth2/identity` | `VerifyOtpResult` | Pending |
| `@udibo/oauth2/identity` | `DefaultAccountLockout` | `Udibo::OAuth2::Identity::Lockout` |
| `@udibo/oauth2/identity` | `AccountLockout` | Pending |
| `@udibo/oauth2/identity` | `AccountLockoutOptions` | Pending |
| `@udibo/oauth2/identity` | `LockoutFailureResult` | Pending |
| `@udibo/oauth2/identity` | `LockoutRecord` | Pending |
| `@udibo/oauth2/identity` | `LockoutStatus` | Pending |
| `@udibo/oauth2/identity` | `LockoutStore` | Pending |
| `@udibo/oauth2/identity` | `MemoryLockoutStore` | `Udibo::OAuth2::Identity::MemoryLockoutStore` |
| `@udibo/oauth2/identity` | `MemoryLockoutStoreOptions` | Pending |
| `@udibo/oauth2/identity` | `IdentityEvent` | Pending |
| `@udibo/oauth2/identity` | `IdentityEventHook` | Pending |
| `@udibo/oauth2/identity` | `SignInCodeFailureReason` | Pending |
| `@udibo/oauth2/identity` | `SignInFailureReason` | Pending |
| `@udibo/oauth2/identity` | `IdentityError` | `Udibo::OAuth2::Identity::Error` |
| `@udibo/oauth2/identity` | `IdentityErrorCode` | Pending |
| `@udibo/oauth2/identity` | `IdentityErrorOptions` | Pending |
| `@udibo/oauth2/identity` | `IdentityErrorStatus` | Pending |
| `@udibo/oauth2/identity` | `identityErrorStatus` | Pending |
| `@udibo/oauth2/identity` | `isIdentityError` | Pending |
| `@udibo/oauth2/identity` | `MemoryRateLimitStore` | `Udibo::OAuth2::Identity::MemoryRateLimitStore` |
| `@udibo/oauth2/identity` | `DefaultRateLimiter` | `Udibo::OAuth2::Identity::RateLimiter` |
| `@udibo/oauth2/identity` | `RateLimiter` | Pending |
| `@udibo/oauth2/identity` | `RateLimiterOptions` | Pending |
| `@udibo/oauth2/identity` | `RateLimitResult` | Pending |
| `@udibo/oauth2/identity` | `RateLimitStore` | Pending |
| `@udibo/oauth2/identity` | `CaptchaOutcome` | Pending |
| `@udibo/oauth2/identity` | `CaptchaProvider` | Pending |
| `@udibo/oauth2/identity` | `CaptchaVerifyContext` | Pending |
| `@udibo/oauth2/identity` | `CaptchaVerifyResult` | Pending |
| `@udibo/oauth2/identity` | `verifyCaptcha` | Pending |
| `@udibo/oauth2/identity` | `VerifyCaptchaOptions` | Pending |
| `@udibo/oauth2/identity` | `assertPasswordPolicy` | Pending |
| `@udibo/oauth2/identity` | `checkPasswordPolicy` | Pending |
| `@udibo/oauth2/identity` | `PasswordPolicy` | Pending |
| `@udibo/oauth2/identity` | `PasswordPolicyResult` | Pending |
| `@udibo/oauth2/identity` | `BreachedPasswordOptions` | Pending |
| `@udibo/oauth2/identity` | `breachedPasswordValidator` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthError` | `Udibo::OAuth2::Identity::ExternalError` |
| `@udibo/oauth2/identity/external` | `ExternalAuthErrorCode` | Pending |
| `@udibo/oauth2/identity/external` | `isExternalAuthError` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthorizationUrlInput` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthTransient` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalProfile` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalProfileInput` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalProvider` | Pending |
| `@udibo/oauth2/identity/external` | `restoreExternalAuthTransient` | Pending |
| `@udibo/oauth2/identity/external` | `StoredExternalAuthTransient` | Pending |
| `@udibo/oauth2/identity/external` | `storedExternalAuthTransient` | Pending |
| `@udibo/oauth2/identity/external` | `DEFAULT_MAX_TRANSIENT_AGE_MS` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthFinishInput` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlow` | `Udibo::OAuth2::Identity::ExternalAuthFlow` |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlowOptions` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartInput` | Pending |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartResult` | Pending |
| `@udibo/oauth2/identity/external` | `oidcProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `OidcProviderOptions` | Pending |
| `@udibo/oauth2/identity/external` | `AzpPolicy` | Pending |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Pending |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_TTL_MS` | Pending |
| `@udibo/oauth2/identity/external` | `DiscoveryCache` | `Udibo::OAuth2::DiscoveryCache` |
| `@udibo/oauth2/identity/external` | `DiscoveryCacheEntry` | `Udibo::OAuth2::DiscoveryCacheEntry` |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCache` | `Udibo::OAuth2::MemoryDiscoveryCache` |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCacheOptions` | Pending |
| `@udibo/oauth2/identity/external` | `googleProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `GoogleProviderOptions` | Pending |
| `@udibo/oauth2/identity/external` | `githubProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `GithubProviderOptions` | Pending |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapper` | Pending |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapping` | Pending |
| `@udibo/oauth2/identity/external` | `oauth2Provider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `OAuth2ProviderOptions` | Pending |
| `@udibo/oauth2/identity/external` | `OAuth2TokenResult` | Pending |
| `@udibo/oauth2/identity/external` | `discordProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `DiscordProviderOptions` | Pending |
| `@udibo/oauth2/identity/external` | `appleProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `AppleProviderOptions` | Pending |
| `@udibo/oauth2/identity/external` | `APPLE_AUDIENCE` | Pending |
| `@udibo/oauth2/identity/external` | `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | Pending |
| `@udibo/oauth2/identity/external` | `AppleClientSecretFactory` | Pending |
| `@udibo/oauth2/identity/external` | `AppleClientSecretOptions` | Pending |
| `@udibo/oauth2/identity/external` | `createAppleClientSecretFactory` | Pending |
| `@udibo/oauth2/identity/external` | `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | Pending |
| `@udibo/oauth2/identity/external` | `generateAppleClientSecret` | Pending |
| `@udibo/oauth2/identity/mfa` | `buildOtpauthUri` | Pending |
| `@udibo/oauth2/identity/mfa` | `decodeTotpSecret` | `Udibo::OAuth2::Identity::Totp.decode` |
| `@udibo/oauth2/identity/mfa` | `GeneratedTotpSecret` | Pending |
| `@udibo/oauth2/identity/mfa` | `generateTotpCode` | `Udibo::OAuth2::Identity::Totp` |
| `@udibo/oauth2/identity/mfa` | `GenerateTotpCodeOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `generateTotpSecret` | `Udibo::OAuth2::Identity::Totp.generate` |
| `@udibo/oauth2/identity/mfa` | `OtpauthUriOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `TotpAlgorithm` | Pending |
| `@udibo/oauth2/identity/mfa` | `TotpVerification` | Pending |
| `@udibo/oauth2/identity/mfa` | `verifyTotpCode` | `Udibo::OAuth2::Identity::Totp` |
| `@udibo/oauth2/identity/mfa` | `VerifyTotpCodeOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `GeneratedRecoveryCodes` | Pending |
| `@udibo/oauth2/identity/mfa` | `generateRecoveryCodes` | `Udibo::OAuth2::Identity::RecoveryCodes.generate` |
| `@udibo/oauth2/identity/mfa` | `GenerateRecoveryCodesOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `hashRecoveryCode` | `Udibo::OAuth2::Identity::RecoveryCodes.digest` |
| `@udibo/oauth2/identity/mfa` | `normalizeRecoveryCode` | `Udibo::OAuth2::Identity::RecoveryCodes.normalize` |
| `@udibo/oauth2/identity/mfa` | `RECOVERY_CODE_LENGTH` | Pending |
| `@udibo/oauth2/identity/mfa` | `RecoveryCodeVerification` | Pending |
| `@udibo/oauth2/identity/mfa` | `verifyRecoveryCode` | `Udibo::OAuth2::Identity::RecoveryCodes.verify` |
| `@udibo/oauth2/identity/mfa` | `VerifyRecoveryCodeOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `MemoryMfaStore` | `Udibo::OAuth2::Identity::MemoryMfaStore` |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentConfirmation` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStart` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStatus` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaService` | `Udibo::OAuth2::Identity::MfaService` |
| `@udibo/oauth2/identity/mfa` | `MfaServiceOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaStore` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaTotpOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaTotpRecord` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaVerification` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyFailureReason` | Pending |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyOptions` | Pending |
| `@udibo/oauth2/identity/mfa` | `StartEnrollmentOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `DEFAULT_PASSKEY_ALGORITHMS` | Pending |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyAuthenticationOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyRegistrationOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyChallengeStore` | `Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore` |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyStore` | `Udibo::OAuth2::Identity::MemoryPasskeyStore` |
| `@udibo/oauth2/identity/passkeys` | `Passkey` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PASSKEY_AMR` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAddResult` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAlgorithm` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationResponse` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyCeremony` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallenge` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallengeStore` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistration` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationFailureReason` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationResponse` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRelyingParty` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyService` | `Udibo::OAuth2::Identity::PasskeyService` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyServiceOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyStore` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUse` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUser` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUserVerification` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerification` | Pending |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerifyFailureReason` | Pending |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyAuthenticationOptions` | Pending |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyRegistrationOptions` | Pending |
| `@udibo/oauth2/identity/migration` | `LegacyPasswordVerifier` | `Udibo::OAuth2::Identity::LegacyVerifier` |
| `@udibo/oauth2/identity/migration` | `PasswordNotCheckedError` | `Udibo::OAuth2::Identity::PasswordNotChecked` |
| `@udibo/oauth2/identity/migration` | `findLegacyVerifier` | Pending |
| `@udibo/oauth2/identity/migration` | `verifyLegacyPassword` | Pending |
| `@udibo/oauth2/identity/migration` | `PhcHash` | Pending |
| `@udibo/oauth2/identity/migration` | `parsePhc` | `Udibo::OAuth2::Identity::LegacyVerifier.parse_phc` |
| `@udibo/oauth2/identity/migration` | `Pbkdf2VerifierOptions` | Pending |
| `@udibo/oauth2/identity/migration` | `pbkdf2Verifier` | `Udibo::OAuth2::Identity::LegacyVerifier.new` |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerConstructor` | Pending |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServer` | Pending |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerVariables` | Pending |
| `@udibo/oauth2/hono/resource-server` | `OAUTH2_CONTEXT_KEY` | Pending |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthenticateUserFn` | Pending |
| `@udibo/oauth2/hono/authorization-server` | `HonoHandleConsentFn` | Pending |
| `@udibo/oauth2/hono/authorization-server` | `HonoRoutesOptions` | Pending |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizeHandlerOptions` | Pending |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServerConstructor` | Pending |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServer` | Pending |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutSubject` | Pending |
| `@udibo/oauth2/hono/bff` | `BffCallbackError` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBff` | `Udibo::OAuth2::Bff` |
| `@udibo/oauth2/hono/bff` | `HonoBffBackchannelOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBffCookieOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBffCsrfOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBffOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBffPaths` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBffResourceServer` | Pending |
| `@udibo/oauth2/hono/bff` | `SessionCookieTooLargeError` | Pending |
| `@udibo/oauth2/hono/bff` | `AuthRequestCookieOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `AuthRequestStorageFactory` | Pending |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorage` | Pending |
| `@udibo/oauth2/hono/bff` | `encryptedCookieAuthRequestStorage` | Pending |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorageOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `MemoryAuthRequestStorageFactory` | Pending |
| `@udibo/oauth2/hono/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | Pending |
| `@udibo/oauth2/hono/bff` | `HonoBffProxyOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutStore` | Pending |
| `@udibo/oauth2/hono/bff` | `BoundedSessionStore` | Pending |
| `@udibo/oauth2/hono/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | Pending |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStore` | Pending |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStoreOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `matchesLogout` | Pending |
| `@udibo/oauth2/hono/bff` | `MemorySessionStore` | `Udibo::OAuth2::MemorySessionStore` |
| `@udibo/oauth2/hono/bff` | `MemorySessionStoreOptions` | Pending |
| `@udibo/oauth2/hono/bff` | `RefreshLease` | `Udibo::OAuth2::MemorySessionStore::Lease` |
| `@udibo/oauth2/hono/bff` | `RefreshLockStore` | Pending |
| `@udibo/oauth2/hono/bff` | `restoreSessionData` | Pending |
| `@udibo/oauth2/hono/bff` | `SessionData` | Pending |
| `@udibo/oauth2/hono/bff` | `SessionStore` | Pending |
| `@udibo/oauth2/hono/bff` | `sessionStoreMaxAgeMs` | Pending |
| `@udibo/oauth2/hono/bff` | `StoredSessionData` | Pending |
| `@udibo/oauth2/hono/bff` | `storedSessionData` | Pending |
| `@udibo/oauth2/hono/bff` | `supportsBackchannelLogout` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `CreateTestSessionOptions` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `createTestSession` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `CreateAuthenticatedTestSessionOptions` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `createAuthenticatedTestSession` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `forceTokenExpiry` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `readTestSession` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `SessionStoreContractOptions` | Pending |
| `@udibo/oauth2/hono/bff/testing` | `runSessionStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.session_store` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityPaths` | Pending |
| `@udibo/oauth2/hono/identity` | `HonoIdentityCsrfOptions` | Pending |
| `@udibo/oauth2/hono/identity` | `HonoIdentityOptions` | Pending |
| `@udibo/oauth2/hono/identity` | `honoIdentityRoutes` | Pending |
| `@udibo/oauth2/hono/log` | `redactedRequestTarget` | Pending |
| `@udibo/oauth2/hono/log` | `requestLogger` | Pending |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServerConstructor` | Pending |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServer` | Pending |
| `@udibo/oauth2/express/resource-server` | `ExpressMiddleware` | Pending |
| `@udibo/oauth2/express/resource-server` | `ExpressNextFunction` | Pending |
| `@udibo/oauth2/express/resource-server` | `ExpressRequestLike` | Pending |
| `@udibo/oauth2/express/resource-server` | `ExpressResponseLike` | Pending |
| `@udibo/oauth2/express/resource-server` | `OAUTH2_CONTEXT_KEY` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthenticateUserFn` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressHandleConsentFn` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressRoutesOptions` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizeHandlerOptions` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServerConstructor` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServer` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressMiddleware` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressNextFunction` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressRequestLike` | Pending |
| `@udibo/oauth2/express/authorization-server` | `ExpressResponseLike` | Pending |
| `@udibo/oauth2/react` | `OAuth2Context` | Browser only |
| `@udibo/oauth2/react` | `OAuth2ContextValue` | Browser only |
| `@udibo/oauth2/react` | `OAuth2State` | Browser only |
| `@udibo/oauth2/react` | `OAuth2Provider` | Browser only |
| `@udibo/oauth2/react` | `OAuth2ProviderProps` | Browser only |
| `@udibo/oauth2/react` | `useBffClient` | Browser only |
| `@udibo/oauth2/react` | `useDirectClient` | Browser only |
| `@udibo/oauth2/react` | `useOAuth2` | Browser only |
| `@udibo/oauth2/react` | `UseOAuth2Result` | Browser only |
| `@udibo/oauth2/react` | `useAuthorization` | Browser only |
| `@udibo/oauth2/react` | `RequireAuth` | Browser only |
| `@udibo/oauth2/react` | `RequireAuthProps` | Browser only |
| `@udibo/oauth2/react` | `OAuth2Callback` | Browser only |
| `@udibo/oauth2/react` | `OAuth2CallbackProps` | Browser only |
| `@udibo/oauth2/react/components` | `useAuthForm` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFieldProps` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormState` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormStatus` | Browser only |
| `@udibo/oauth2/react/components` | `UseAuthFormOptions` | Browser only |
| `@udibo/oauth2/react/components` | `AccountActionHandler` | Browser only |
| `@udibo/oauth2/react/components` | `AccountActionResult` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormErrors` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormResult` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormValues` | Browser only |
| `@udibo/oauth2/react/components` | `AuthSubmitHandler` | Browser only |
| `@udibo/oauth2/react/components` | `BaseAuthFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `BaseClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `PasskeyOption` | Browser only |
| `@udibo/oauth2/react/components` | `SocialProvider` | Browser only |
| `@udibo/oauth2/react/components` | `SocialProvidersProps` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormClassNamesProvider` | Browser only |
| `@udibo/oauth2/react/components` | `useAuthFormClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `AuthFormClassNamesProviderProps` | Browser only |
| `@udibo/oauth2/react/components` | `SignInForm` | Browser only |
| `@udibo/oauth2/react/components` | `SignInFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `SignInLabels` | Browser only |
| `@udibo/oauth2/react/components` | `SignInValues` | Browser only |
| `@udibo/oauth2/react/components` | `SignUpForm` | Browser only |
| `@udibo/oauth2/react/components` | `SignUpFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `SignUpLabels` | Browser only |
| `@udibo/oauth2/react/components` | `SignUpValues` | Browser only |
| `@udibo/oauth2/react/components` | `RequestPasswordResetForm` | Browser only |
| `@udibo/oauth2/react/components` | `RequestPasswordResetFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `RequestPasswordResetLabels` | Browser only |
| `@udibo/oauth2/react/components` | `RequestPasswordResetValues` | Browser only |
| `@udibo/oauth2/react/components` | `ResetPasswordForm` | Browser only |
| `@udibo/oauth2/react/components` | `ResetPasswordFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `ResetPasswordLabels` | Browser only |
| `@udibo/oauth2/react/components` | `ResetPasswordValues` | Browser only |
| `@udibo/oauth2/react/components` | `MfaEnrollmentForm` | Browser only |
| `@udibo/oauth2/react/components` | `MfaEnrollmentData` | Browser only |
| `@udibo/oauth2/react/components` | `MfaEnrollmentFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `MfaEnrollmentLabels` | Browser only |
| `@udibo/oauth2/react/components` | `MfaEnrollmentValues` | Browser only |
| `@udibo/oauth2/react/components` | `MfaChallengeForm` | Browser only |
| `@udibo/oauth2/react/components` | `MfaChallengeFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `MfaChallengeLabels` | Browser only |
| `@udibo/oauth2/react/components` | `MfaChallengeMethod` | Browser only |
| `@udibo/oauth2/react/components` | `MfaChallengeValues` | Browser only |
| `@udibo/oauth2/react/components` | `UserMenu` | Browser only |
| `@udibo/oauth2/react/components` | `UserMenuClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `UserMenuLabels` | Browser only |
| `@udibo/oauth2/react/components` | `UserMenuProps` | Browser only |
| `@udibo/oauth2/react/components` | `SessionList` | Browser only |
| `@udibo/oauth2/react/components` | `SessionListClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `SessionListItem` | Browser only |
| `@udibo/oauth2/react/components` | `SessionListLabels` | Browser only |
| `@udibo/oauth2/react/components` | `SessionListProps` | Browser only |
| `@udibo/oauth2/react/components` | `SessionListState` | Browser only |
| `@udibo/oauth2/react/components` | `LinkedAccounts` | Browser only |
| `@udibo/oauth2/react/components` | `LinkedAccount` | Browser only |
| `@udibo/oauth2/react/components` | `LinkedAccountsClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `LinkedAccountsLabels` | Browser only |
| `@udibo/oauth2/react/components` | `LinkedAccountsProps` | Browser only |
| `@udibo/oauth2/react/components` | `LinkedAccountsState` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeys` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeyCreateHandler` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeyCreateInput` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeyCreateResult` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeyItem` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeyPermissionOption` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeysClassNames` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeysLabels` | Browser only |
| `@udibo/oauth2/react/components` | `ApiKeysProps` | Browser only |
| `@udibo/oauth2/react/components` | `ChangePasswordForm` | Browser only |
| `@udibo/oauth2/react/components` | `ChangePasswordFormProps` | Browser only |
| `@udibo/oauth2/react/components` | `ChangePasswordLabels` | Browser only |
| `@udibo/oauth2/react/components` | `ChangePasswordValues` | Browser only |
| `@udibo/oauth2/react/testing` | `MockOAuth2ClientState` | Browser only |
| `@udibo/oauth2/react/testing` | `MockOAuth2Controls` | Browser only |
| `@udibo/oauth2/react/testing` | `MockOAuth2Client` | Browser only |
| `@udibo/oauth2/react/testing` | `MockBffClient` | Browser only |
| `@udibo/oauth2/react/testing` | `MockDirectClient` | Browser only |
| `@udibo/oauth2/react/testing` | `createMockOAuth2Client` | Browser only |
| `@udibo/oauth2/react/testing` | `createMockBffClient` | Browser only |
| `@udibo/oauth2/react/testing` | `createMockDirectClient` | Browser only |
| `@udibo/oauth2/react/testing` | `MockOAuth2ProviderProps` | Browser only |
| `@udibo/oauth2/react/testing` | `MockOAuth2Provider` | Browser only |
| `@udibo/oauth2/testing` | `ManualClock` | `Udibo::OAuth2::Testing::ManualClock` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeService` | `Udibo::OAuth2::Testing::MemoryAuthorizationCodeService` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeServiceOptions` | Pending |
| `@udibo/oauth2/testing` | `MemoryClientService` | `Udibo::OAuth2::Testing::MemoryClientService` |
| `@udibo/oauth2/testing` | `MemoryClientServiceOptions` | Pending |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationService` | `Udibo::OAuth2::Testing::MemoryDeviceAuthorizationService` |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationServiceOptions` | Pending |
| `@udibo/oauth2/testing` | `MemoryTokenStore` | `Udibo::OAuth2::Testing::MemoryTokenStore` |
| `@udibo/oauth2/testing` | `MemoryTokenStoreOptions` | Pending |
| `@udibo/oauth2/testing` | `MemoryUserService` | `Udibo::OAuth2::Testing::MemoryUserService` |
| `@udibo/oauth2/testing` | `MemoryUserServiceOptions` | Pending |
| `@udibo/oauth2/testing` | `MemoryUserShape` | Pending |
| `@udibo/oauth2/testing` | `createMemoryAuthorizationServer` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer.new` |
| `@udibo/oauth2/testing` | `CreateMemoryAuthorizationServerOptions` | Pending |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerClientSeed` | Pending |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerGrants` | Pending |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerHarness` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerUserSeed` | Pending |
| `@udibo/oauth2/testing` | `createFakeTenant` | `Udibo::OAuth2::Testing::FakeTenant.new` |
| `@udibo/oauth2/testing` | `FakeTenant` | `Udibo::OAuth2::Testing::FakeTenant` |
| `@udibo/oauth2/testing` | `FakeTenantClient` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantGrant` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantLinkedAccount` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantMachinePermission` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantMembership` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantOptions` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantOrganization` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantOrganizationRole` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantSignIn` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantSubject` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantTokenRequest` | Pending |
| `@udibo/oauth2/testing` | `FakeTenantUser` | Pending |
| `@udibo/oauth2/testing` | `TestPasskeyAlgorithm` | Pending |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticateOptions` | Pending |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticator` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator` |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticatorOptions` | Pending |
| `@udibo/oauth2/testing` | `TestPasskeyCredential` | Pending |
| `@udibo/oauth2/testing` | `TestPasskeyRegisterOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runUserServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.user_service` |
| `@udibo/oauth2/testing/contract` | `UserServiceContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `ClientServiceContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runClientServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.client_service` |
| `@udibo/oauth2/testing/contract` | `ContractTokenStore` | Pending |
| `@udibo/oauth2/testing/contract` | `runTokenStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.token_store` |
| `@udibo/oauth2/testing/contract` | `TokenStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runTokenGeneratorContractTests` | `Udibo::OAuth2::Testing::Contracts.token_generator` |
| `@udibo/oauth2/testing/contract` | `runTokenPolicyContractTests` | `Udibo::OAuth2::Testing::Contracts.token_policy` |
| `@udibo/oauth2/testing/contract` | `TokenGeneratorContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `TokenPolicyContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runTokenExchangeContractTests` | `Udibo::OAuth2::Testing::Contracts.token_exchange` |
| `@udibo/oauth2/testing/contract` | `TokenExchangeContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `DpopReplayStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `DpopTokenStorageContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runDpopReplayStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.dpop_replay_store` |
| `@udibo/oauth2/testing/contract` | `runDpopTokenStorageContractTests` | `Udibo::OAuth2::Testing::Contracts.dpop_token_storage` |
| `@udibo/oauth2/testing/contract` | `RotationTokenStore` | Pending |
| `@udibo/oauth2/testing/contract` | `runTokenRotationContractTests` | `Udibo::OAuth2::Testing::Contracts.token_rotation` |
| `@udibo/oauth2/testing/contract` | `TokenRotationBarriers` | Pending |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractServices` | Pending |
| `@udibo/oauth2/testing/contract` | `CodeExchangeBarriers` | Pending |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractServices` | Pending |
| `@udibo/oauth2/testing/contract` | `runCodeExchangeContractTests` | `Udibo::OAuth2::Testing::Contracts.code_exchange` |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeBarriers` | Pending |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractServices` | Pending |
| `@udibo/oauth2/testing/contract` | `runDeviceCodeExchangeContractTests` | `Udibo::OAuth2::Testing::Contracts.device_code_exchange` |
| `@udibo/oauth2/testing/contract` | `runTokenReaderContractTests` | `Udibo::OAuth2::Testing::Contracts.token_reader` |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractFixture` | Pending |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `AuthorizationCodeServiceContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runAuthorizationCodeServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.authorization_code_service` |
| `@udibo/oauth2/testing/contract` | `DeviceAuthorizationServiceContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runDeviceAuthorizationServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.device_authorization_service` |
| `@udibo/oauth2/testing/contract` | `MfaStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runMfaStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.mfa_store` |
| `@udibo/oauth2/testing/contract` | `PasskeyChallengeStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `PasskeyStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runPasskeyChallengeStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.passkey_challenge_store` |
| `@udibo/oauth2/testing/contract` | `runPasskeyStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.passkey_store` |
| `@udibo/oauth2/testing/contract` | `runTokenFlowStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.token_flow_store` |
| `@udibo/oauth2/testing/contract` | `TokenFlowStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `OtpStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runOtpStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.otp_store` |
| `@udibo/oauth2/testing/contract` | `RateLimitStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runRateLimitStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.rate_limit_store` |
| `@udibo/oauth2/testing/contract` | `LockoutStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runLockoutStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.lockout_store` |
| `@udibo/oauth2/testing/contract` | `AuthRequestStorageContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runAuthRequestStorageContractTests` | `Udibo::OAuth2::Testing::Contracts.auth_request_storage` |
| `@udibo/oauth2/testing/contract` | `DiscoveryCacheContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runDiscoveryCacheContractTests` | `Udibo::OAuth2::Testing::Contracts.discovery_cache` |
| `@udibo/oauth2/testing/contract` | `runTenantContractTests` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractClient` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractFixture` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractMachineClientOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractMachinePermission` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractProfile` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractSignInOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `TenantContractTokens` | Pending |
| `@udibo/oauth2/testing/contract` | `IdentityUserContractProfile` | Pending |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractFixture` | Pending |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runIdentityUserStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.identity_user_store` |
| `@udibo/oauth2/testing/contract` | `IdentitySessionContractState` | Pending |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractFixture` | Pending |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractFixture` | Pending |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractOptions` | Pending |
| `@udibo/oauth2/testing/contract` | `runListableSessionServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.listable_session_service` |
| `@udibo/oauth2/testing/contract` | `runRevocableSessionServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.revocable_session_service` |
| `@udibo/oauth2/crypto` | `timingSafeEqualString` | Pending |
| `@udibo/oauth2/crypto` | `base64urlEncode` | Pending |
| `@udibo/oauth2/crypto` | `base64urlDecode` | Pending |
| `@udibo/oauth2/crypto` | `randomToken` | Pending |
| `@udibo/oauth2/crypto` | `deriveSealKey` | Pending |
| `@udibo/oauth2/crypto` | `seal` | Pending |
| `@udibo/oauth2/crypto` | `unseal` | Pending |
| `@udibo/oauth2/crypto` | `sealJson` | Pending |
| `@udibo/oauth2/crypto` | `unsealJson` | Pending |
| `@udibo/oauth2/crypto` | `sha256Hash` | Pending |
| `@udibo/oauth2/crypto` | `toArrayBuffer` | Pending |
| `@udibo/oauth2/clock` | `Clock` | `Udibo::OAuth2::Clock` |
| `@udibo/oauth2/clock` | `systemClock` | Pending |
| `@udibo/oauth2/clock` | `epochSeconds` | Pending |
| `@udibo/oauth2/url` | `DEFAULT_MAX_RETURN_TO_LENGTH` | Pending |
| `@udibo/oauth2/url` | `SafeReturnToOptions` | Pending |
| `@udibo/oauth2/url` | `safeReturnTo` | Pending |
| `@udibo/oauth2/url` | `LoginContinuationOptions` | Pending |
| `@udibo/oauth2/url` | `loginContinuation` | Pending |
