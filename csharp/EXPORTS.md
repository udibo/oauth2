# TypeScript to C# export map

Regenerate with `node scripts/export-map.ts` in csharp/. CI validates the mapped C# names against the public API and refuses unaccounted exports.

| Import | TypeScript | C# |
| --- | --- | --- |
| `@udibo/oauth2/server` | `AccessTokenFormat` | AccessTokenFormat |
| `@udibo/oauth2/server` | `ClientCredentials` | ClientCredentials |
| `@udibo/oauth2/server` | `Client` | IClient |
| `@udibo/oauth2/server` | `AuthorizeAuthenticationRequest` | `AuthorizeAuthenticationRequest<TClient>` |
| `@udibo/oauth2/server` | `AuthenticationContext` | AuthenticationContext |
| `@udibo/oauth2/server` | `AuthenticationRequest` | `AuthorizeAuthenticationRequest<TClient>` |
| `@udibo/oauth2/server` | `ActorClaim` | ActorClaim |
| `@udibo/oauth2/server` | `IntrospectionResponse` | `AuthorizationServer<TClient, TUser>.HandleIntrospectionRequestAsync` |
| `@udibo/oauth2/server` | `RefreshToken` | `RefreshToken<TClient, TUser>` |
| `@udibo/oauth2/server` | `Token` | `Token<TClient, TUser>` |
| `@udibo/oauth2/server` | `TokenConfirmation` | TokenConfirmation |
| `@udibo/oauth2/server` | `TokenResponse` | TokenResponse |
| `@udibo/oauth2/server` | `User` | IUser |
| `@udibo/oauth2/server` | `OAuth2Types` | TypeScript type registry. .NET uses generic type parameters on services. |
| `@udibo/oauth2/server` | `Scope` | Scope |
| `@udibo/oauth2/server` | `ScopeSyntaxError` | System.FormatException |
| `@udibo/oauth2/server` | `isSecretPlaceholder` | Secret.Placeholder |
| `@udibo/oauth2/server` | `Secret` | Secret |
| `@udibo/oauth2/server` | `SECRET_PLACEHOLDER` | Secret.Placeholder |
| `@udibo/oauth2/server` | `SecretInput` | Secret |
| `@udibo/oauth2/server` | `Authorization` | Authorization |
| `@udibo/oauth2/server` | `authorizationFromClaims` | Authorization.Authorization |
| `@udibo/oauth2/server` | `AuthorizationFailure` | AuthorizationFailure |
| `@udibo/oauth2/server` | `AuthorizationInit` | Authorization.FromValues |
| `@udibo/oauth2/server` | `OrganizationContext` | Authorization |
| `@udibo/oauth2/server` | `OrganizationMatch` | RequireConditions |
| `@udibo/oauth2/server` | `OrganizationRequirement` | RequireConditions |
| `@udibo/oauth2/server` | `RequireConditions` | RequireConditions |
| `@udibo/oauth2/server` | `AccessDeniedError` | ErrorCode.AccessDenied |
| `@udibo/oauth2/server` | `AccountSelectionRequiredError` | ErrorCode.AccountSelectionRequired |
| `@udibo/oauth2/server` | `AuthorizationPendingError` | ErrorCode.AuthorizationPending |
| `@udibo/oauth2/server` | `ConsentRequiredError` | ErrorCode.ConsentRequired |
| `@udibo/oauth2/server` | `ExpiredTokenError` | ErrorCode.ExpiredToken |
| `@udibo/oauth2/server` | `InsufficientPermissionsError` | ErrorCode.InsufficientPermissions |
| `@udibo/oauth2/server` | `InsufficientScopeError` | ErrorCode.InsufficientScope |
| `@udibo/oauth2/server` | `InteractionRequiredError` | ErrorCode.InteractionRequired |
| `@udibo/oauth2/server` | `InvalidClientError` | ErrorCode.InvalidClient |
| `@udibo/oauth2/server` | `InvalidDpopProofError` | ErrorCode.InvalidDPoPProof |
| `@udibo/oauth2/server` | `InvalidGrantError` | ErrorCode.InvalidGrant |
| `@udibo/oauth2/server` | `InvalidRequestError` | ErrorCode.InvalidRequest |
| `@udibo/oauth2/server` | `InvalidScopeError` | ErrorCode.InvalidScope |
| `@udibo/oauth2/server` | `InvalidTokenError` | ErrorCode.InvalidToken |
| `@udibo/oauth2/server` | `InvalidTargetError` | ErrorCode.InvalidTarget |
| `@udibo/oauth2/server` | `isLocalOAuth2Error` | OAuth2Exception |
| `@udibo/oauth2/server` | `isOAuth2Error` | Pattern match OAuth2Exception or UpstreamOAuth2Exception. Only the former may cross the local boundary. |
| `@udibo/oauth2/server` | `isUpstreamOAuth2Error` | UpstreamOAuth2Exception |
| `@udibo/oauth2/server` | `LoginRequiredError` | ErrorCode.LoginRequired |
| `@udibo/oauth2/server` | `OAuth2Error` | OAuth2Exception |
| `@udibo/oauth2/server` | `RequestNotSupportedError` | ErrorCode.RequestNotSupported |
| `@udibo/oauth2/server` | `RequestUriNotSupportedError` | ErrorCode.RequestUriNotSupported |
| `@udibo/oauth2/server` | `ServerError` | ErrorCode.ServerError |
| `@udibo/oauth2/server` | `SlowDownError` | ErrorCode.SlowDown |
| `@udibo/oauth2/server` | `TemporarilyUnavailableError` | ErrorCode.TemporarilyUnavailable |
| `@udibo/oauth2/server` | `toOAuth2Error` | OAuth2Exception.FromException |
| `@udibo/oauth2/server` | `UnauthorizedClientError` | ErrorCode.UnauthorizedClient |
| `@udibo/oauth2/server` | `UnsupportedGrantTypeError` | ErrorCode.UnsupportedGrantType |
| `@udibo/oauth2/server` | `UnsupportedResponseTypeError` | ErrorCode.UnsupportedResponseType |
| `@udibo/oauth2/server` | `UnsupportedTokenTypeError` | ErrorCode.UnsupportedTokenType |
| `@udibo/oauth2/server` | `UseDpopNonceError` | ErrorCode.UseDPoPNonce |
| `@udibo/oauth2/server` | `OAuth2ErrorClass` | OAuth2Exception |
| `@udibo/oauth2/server` | `OAuth2ErrorOptions` | OAuth2ErrorOptions |
| `@udibo/oauth2/server` | `OAuth2ProblemDetailsExtensions` | OAuth2ErrorOptions |
| `@udibo/oauth2/server` | `AuthenticationOutcome` | `LoginResult<TUser>` |
| `@udibo/oauth2/server` | `satisfiesAuthenticationRequest` | `AuthorizeAuthenticationRequest<TClient>.IsSatisfiedBy` |
| `@udibo/oauth2/server` | `TokenReader` | `ITokenReader<TClient, TUser>` |
| `@udibo/oauth2/server` | `DPOP_SIGNING_ALGORITHMS` | DpopKey.Algorithm |
| `@udibo/oauth2/server` | `MemoryDpopReplayStore` | MemoryDpopReplayStore |
| `@udibo/oauth2/server` | `verifyDpopProof` | DpopVerifier.VerifyAsync |
| `@udibo/oauth2/server` | `DpopNonceOptions` | IDpopNoncePolicy |
| `@udibo/oauth2/server` | `DpopOptions` | DpopVerifier |
| `@udibo/oauth2/server` | `DpopProof` | DpopProof |
| `@udibo/oauth2/server` | `DpopProofTarget` | DpopTarget |
| `@udibo/oauth2/server` | `DpopReplayStore` | IDpopReplayStore |
| `@udibo/oauth2/server` | `checkRedirectUriPattern` | RedirectUris.CheckPattern |
| `@udibo/oauth2/server` | `isRedirectUriPattern` | RedirectUris.IsPattern |
| `@udibo/oauth2/server` | `matchRedirectUri` | RedirectUris.Match |
| `@udibo/oauth2/server` | `IsPublicSuffix` | PublicSuffixList.IsPublicSuffix |
| `@udibo/oauth2/server` | `RedirectUriPatternRule` | RedirectUriPatternRule |
| `@udibo/oauth2/server` | `RedirectUriPatternViolation` | RedirectUriPatternViolation |
| `@udibo/oauth2/server/authorization` | `EndSessionContext` | `EndSessionContext<TClient>` |
| `@udibo/oauth2/server/authorization` | `EndSessionResult` | EndSessionResult |
| `@udibo/oauth2/server/authorization` | `EndSessionFn` | `AuthorizationServerOptions<TClient, TUser>.EndSessionAsync` |
| `@udibo/oauth2/server/authorization` | `UncheckedServices` | C# checks the client and user types of each grant against AuthorizationServices at compile time. |
| `@udibo/oauth2/server/authorization` | `ServedBy` | C# checks the client and user types of each grant against AuthorizationServices at compile time. |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerGrants` | `AuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerContext` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerOptions` | `AuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `RotatedOutRevocationEvent` | `RotatedOutRevocationEvent<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizeAuthenticationRequest` | `AuthorizeAuthenticationRequest<TClient>` |
| `@udibo/oauth2/server/authorization` | `AuthenticateUserFn` | `AuthorizationServices<TClient, TUser>.AuthenticateUserAsync` |
| `@udibo/oauth2/server/authorization` | `HandleConsentFn` | `AuthorizationServices<TClient, TUser>.HandleConsentAsync` |
| `@udibo/oauth2/server/authorization` | `ResolvedEndpoints` | AuthorizationServerEndpoints |
| `@udibo/oauth2/server/authorization` | `EndpointKey` | ServerEndpoint |
| `@udibo/oauth2/server/authorization` | `BUILT_IN_GRANT_TYPES` | GrantType |
| `@udibo/oauth2/server/authorization` | `isGrantType` | GrantType.TryParse |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_PATHS` | ServerEndpoint |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_METHODS` | ServerEndpoint |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerConstructor` | `AuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServer` | `AuthorizationServer<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `localAuthServerFetch` | Testing.LocalHttpMessageHandler |
| `@udibo/oauth2/server/authorization` | `AuthenticatedClient` | `AuthenticatedClient<TClient>` |
| `@udibo/oauth2/server/authorization` | `authenticateRequestClient` | ClientCredentials.AuthenticateAsync |
| `@udibo/oauth2/server/authorization` | `ClientAuthenticationMethod` | ClientAuthenticationMethod |
| `@udibo/oauth2/server/authorization` | `acceptScope` | Grants.AcceptScopeAsync |
| `@udibo/oauth2/server/authorization` | `bindingExtensions` | AccessTokenExtensions |
| `@udibo/oauth2/server/authorization` | `capAtFamilyExpiry` | Grants.CapAtFamilyExpiry |
| `@udibo/oauth2/server/authorization` | `generateToken` | Grants.GenerateTokenAsync |
| `@udibo/oauth2/server/authorization` | `GenerateTokenRequest` | `AccessTokenRequest<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `Grant` | `ExtensionGrant<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `GrantOptions` | `ExtensionGrant<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `GrantServiceRequirements` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `grantServiceRequirements` | `ExtensionGrant<TClient, TUser>.ValidateServices` |
| `@udibo/oauth2/server/authorization` | `GrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `GrantSettings` | GrantSettings |
| `@udibo/oauth2/server/authorization` | `grantSettings` | GrantSettings |
| `@udibo/oauth2/server/authorization` | `parseScope` | Grants.ParseScope |
| `@udibo/oauth2/server/authorization` | `saveIssuedToken` | Grants.SaveIssuedTokenAsync |
| `@udibo/oauth2/server/authorization` | `TokenRequest` | `GrantRequest<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenRequestBinding` | TokenConfirmation |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrant` | AuthorizationCodeGrant |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantOptions` | AuthorizationCodeGrant |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `CodeReuseEvent` | `AuthorizationServices<TClient, TUser>.OnCodeReuseAsync` |
| `@udibo/oauth2/server/authorization` | `GenerateAuthorizationCodeOptions` | `IAuthorizationCodeService<TClient, TUser>.GenerateCodeAsync` |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrant` | ClientCredentialsGrant |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantOptions` | ClientCredentialsGrant |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `checkClientTokenSizes` | ClientTokenSizes.Check |
| `@udibo/oauth2/server/authorization` | `CheckClientTokenSizesOptions` | ClientTokenSizeOptions |
| `@udibo/oauth2/server/authorization` | `ClientTokenSizes` | ClientTokenSizes |
| `@udibo/oauth2/server/authorization` | `jwtTokenGenerator` | `JwtTokenGenerator<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `JwtTokenGeneratorOptions` | `JwtTokenGeneratorOptions<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | `AuthorizationServerOptions<TClient, TUser>.MaxAccessTokenBytes` |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ID_TOKEN_BYTES` | `AuthorizationServerOptions<TClient, TUser>.MaxIdTokenBytes` |
| `@udibo/oauth2/server/authorization` | `exportSigningKeyJwk` | SigningKey.ExportPrivate |
| `@udibo/oauth2/server/authorization` | `GenerateSigningKeyOptions` | SigningKey.Generate |
| `@udibo/oauth2/server/authorization` | `generateSigningKey` | SigningKey.Generate |
| `@udibo/oauth2/server/authorization` | `importSigningKeyJwk` | SigningKey.Import |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProvider` | SigningKeys |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProviderOptions` | SigningKeys |
| `@udibo/oauth2/server/authorization` | `SIGNING_ALGORITHMS` | SigningAlgorithm |
| `@udibo/oauth2/server/authorization` | `SigningAlgorithm` | SigningAlgorithm |
| `@udibo/oauth2/server/authorization` | `SigningKey` | SigningKey |
| `@udibo/oauth2/server/authorization` | `SigningKeyProvider` | SigningKeys |
| `@udibo/oauth2/server/authorization` | `signJwt` | JwsKey.Sign |
| `@udibo/oauth2/server/authorization` | `StaticSigningKeyProvider` | SigningKeys |
| `@udibo/oauth2/server/authorization` | `JwtAccessTokenClient` | IClient |
| `@udibo/oauth2/server/authorization` | `TokenSize` | TokenSize |
| `@udibo/oauth2/server/authorization` | `verifyJwt` | JwsKey.Verify |
| `@udibo/oauth2/server/authorization` | `VerifyJwtOptions` | JwsKey.Verify |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrant` | RefreshTokenGrant |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantOptions` | RefreshTokenGrant |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenReuseEvent` | `TokenReuseEvent<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `PasswordGrant` | PasswordGrant |
| `@udibo/oauth2/server/authorization` | `PasswordGrantOptions` | PasswordGrant |
| `@udibo/oauth2/server/authorization` | `PasswordGrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrant` | DeviceAuthorizationGrant |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantOptions` | DeviceAuthorizationGrant |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrant` | `TokenExchangeGrant<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeContext` | `TokenExchangeContext<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeEvent` | `TokenExchangeEvent<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantOptions` | `TokenExchangeGrant<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantServices` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AccessTokenExtensions` | AccessTokenExtensions |
| `@udibo/oauth2/server/authorization` | `AccessTokenRequest` | `AccessTokenRequest<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeTokenStore` | `IAuthorizationCodeTokenStore<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `CodeExchange` | `CodeExchangeOutcome<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `defaultTokenPolicy` | `DefaultTokenPolicy<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `DefaultTokenPolicyOptions` | `DefaultTokenPolicy<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `DeviceCodeTokenStore` | `IDeviceCodeTokenStore<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `opaqueTokenGenerator` | `OpaqueTokenGenerator<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenRequest` | `RefreshTokenRequest<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenStore` | `IRefreshTokenStore<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `ResourcePolicy` | `ResourcePolicy<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `ResourcePolicyContext` | `ResourcePolicy<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `ScopeDecision` | ScopeDecision |
| `@udibo/oauth2/server/authorization` | `TokenGenerator` | `ITokenGenerator<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenPolicy` | `ITokenPolicy<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenStore` | `ITokenStore<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `TokenTypeHint` | TokenTypeHint |
| `@udibo/oauth2/server/authorization` | `ClientService` | `IClientService<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaults` | AuthorizationCodeDefaults |
| `@udibo/oauth2/server/authorization` | `authorizationCodeServiceDefaults` | AuthorizationCodeDefaults |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaultsOptions` | AuthorizationCodeDefaults |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeService` | `IAuthorizationCodeService<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationKey` | DeviceAuthorizationKey |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationService` | `IDeviceAuthorizationService<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `deviceAuthorizationKey` | DeviceAuthorizationKey.From |
| `@udibo/oauth2/server/authorization` | `UserService` | `IUserService<TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCode` | `AuthorizationCode<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizeParameters` | AuthorizeParameters |
| `@udibo/oauth2/server/authorization` | `AuthenticationRequest` | `AuthorizeAuthenticationRequest<TClient>` |
| `@udibo/oauth2/server/authorization` | `AuthenticationOutcome` | `LoginResult<TUser>` |
| `@udibo/oauth2/server/authorization` | `satisfiesAuthenticationRequest` | `AuthorizeAuthenticationRequest<TClient>.IsSatisfiedBy` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorization` | `DeviceAuthorization<TClient, TUser>` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerMetadata` | `AuthorizationServer<TClient, TUser>.Metadata` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationResponse` | DeviceAuthorizationResponse |
| `@udibo/oauth2/server/authorization` | `ErrorResponse` | OAuth2Exception |
| `@udibo/oauth2/server/authorization` | `OAuth2ErrorCode` | ErrorCode |
| `@udibo/oauth2/server/authorization` | `challengeMethods` | AuthorizationCodeGrant.ChallengeMethods |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MAX_LENGTH` | Pkce.MaxVerifierLength |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MIN_LENGTH` | Pkce.MinVerifierLength |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_PATTERN` | Pkce.IsValidVerifier |
| `@udibo/oauth2/server/authorization` | `generateCodeChallenge` | Pkce.Challenge |
| `@udibo/oauth2/server/authorization` | `generateCodeVerifier` | Pkce.GenerateVerifier |
| `@udibo/oauth2/server/authorization` | `generateState` | Pkce.GenerateState |
| `@udibo/oauth2/server/authorization` | `getChallengeMethod` | AuthorizationCodeGrant.ChallengeMethods |
| `@udibo/oauth2/server/authorization` | `validateCodeChallenge` | Pkce.IsValidChallenge |
| `@udibo/oauth2/server/authorization` | `validateCodeVerifier` | Pkce.IsValidVerifier |
| `@udibo/oauth2/server/authorization` | `verifyCodeChallenge` | Pkce.Verify |
| `@udibo/oauth2/server/authorization` | `ChallengeMethod` | AuthorizationCodeGrant.ChallengeMethods |
| `@udibo/oauth2/server/authorization` | `ChallengeMethods` | AuthorizationCodeGrant.ChallengeMethods |
| `@udibo/oauth2/server/authorization` | `encodeBasicAuth` | BasicAuth.Encode |
| `@udibo/oauth2/server/authorization` | `parseBasicAuth` | BasicAuth.Parse |
| `@udibo/oauth2/server/authorization` | `tryParseBasicAuth` | BasicAuth.ParseOrNull |
| `@udibo/oauth2/server/authorization` | `BasicAuth` | BasicAuth |
| `@udibo/oauth2/server/authorization` | `checkRedirectUriPattern` | RedirectUris.CheckPattern |
| `@udibo/oauth2/server/authorization` | `isRedirectUriPattern` | RedirectUris.IsPattern |
| `@udibo/oauth2/server/authorization` | `matchRedirectUri` | RedirectUris.Match |
| `@udibo/oauth2/server/authorization` | `IsPublicSuffix` | PublicSuffixList.IsPublicSuffix |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternRule` | RedirectUriPatternRule |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternViolation` | RedirectUriPatternViolation |
| `@udibo/oauth2/server/resource` | `BEARER_TOKEN` | TokenScheme.Bearer |
| `@udibo/oauth2/server/resource` | `DPOP_TOKEN` | TokenScheme.DPoP |
| `@udibo/oauth2/server/resource` | `ResourceServerServices` | `ResourceServices<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `ResourceServerContext` | `AuthenticatedContext<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `ResourceServerOptions` | ResourceServerOptions |
| `@udibo/oauth2/server/resource` | `AuthenticatedContext` | `AuthenticatedContext<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `ResourceServerConstructor` | ResourceServerOptions |
| `@udibo/oauth2/server/resource` | `ResourceServer` | `ResourceServer<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReader` | `CombinedTokenReader<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReaderOptions` | `CombinedTokenReader<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReader` | `IntrospectionTokenReader<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReaderOptions` | IntrospectionTokenReaderOptions |
| `@udibo/oauth2/server/resource` | `JwksTokenReader` | `JwksTokenReader<TClient, TUser>` |
| `@udibo/oauth2/server/resource` | `JwksTokenReaderOptions` | JwksTokenReaderOptions |
| `@udibo/oauth2/server/resource` | `JwtAccessTokenClaims` | `AccessTokenMapping<TClient, TUser>.GetClientAsync` |
| `@udibo/oauth2/server/public-suffix` | `isPublicSuffix` | PublicSuffixList.IsPublicSuffix |
| `@udibo/oauth2/server/public-suffix` | `publicSuffixListInfo` | PublicSuffixList.Source |
| `@udibo/oauth2/client` | `BaseLoginOptions` | LoginOptions |
| `@udibo/oauth2/client` | `BaseOptions` | DirectClientOptions |
| `@udibo/oauth2/client` | `LoginRedirect` | AuthorizationRedirect |
| `@udibo/oauth2/client` | `LogoutOptions` | DirectClient.LogoutAsync |
| `@udibo/oauth2/client` | `LogoutRedirect` | DirectClient.LogoutAsync |
| `@udibo/oauth2/client` | `OAuth2Client` | DirectClient |
| `@udibo/oauth2/client` | `SessionState` | BffSessionState |
| `@udibo/oauth2/client` | `SIGNED_OUT` | BffSessionState.IsAuthenticated |
| `@udibo/oauth2/client` | `UserInfoClaims` | DirectClient.GetUserInfoAsync |
| `@udibo/oauth2/client` | `BffClient` | Browser-side BFF client for JavaScript applications. |
| `@udibo/oauth2/client` | `BffClientOptions` | Browser-side BFF client for JavaScript applications. |
| `@udibo/oauth2/client` | `BffEndpoints` | BffPaths |
| `@udibo/oauth2/client` | `AuthorizationCallbackResult` | AuthorizationCallbackResult |
| `@udibo/oauth2/client` | `AuthorizationRedirect` | AuthorizationRedirect |
| `@udibo/oauth2/client` | `AuthorizedRequest` | DirectClient.SendAsync |
| `@udibo/oauth2/client` | `AuthorizationServerEndpoints` | AuthorizationServerEndpoints |
| `@udibo/oauth2/client` | `DeviceAuthorizationOptions` | DeviceAuthorizationGrant |
| `@udibo/oauth2/client` | `DirectClient` | DirectClient |
| `@udibo/oauth2/client` | `DirectClientOptions` | DirectClientOptions |
| `@udibo/oauth2/client` | `ExchangeOptions` | DirectClient.ExchangeAuthorizationCodeAsync |
| `@udibo/oauth2/client` | `RefreshExchangeOptions` | DirectClient.ExchangeRefreshTokenAsync |
| `@udibo/oauth2/client` | `ExchangeResult` | AuthorizationCallbackResult |
| `@udibo/oauth2/client` | `IntrospectionResult` | DirectClient.IntrospectAsync |
| `@udibo/oauth2/client` | `LoginOptions` | LoginOptions |
| `@udibo/oauth2/client` | `LogoutTokenSubject` | LogoutTokenSubject |
| `@udibo/oauth2/client` | `PollDeviceTokenOptions` | DirectClient.PollDeviceTokenAsync |
| `@udibo/oauth2/client` | `PrivateNetworkRefusedError` | PublicNetwork refuses the connection with System.Net.Http.HttpRequestException. |
| `@udibo/oauth2/client` | `VerifyIssuerOptions` | DirectClientOptions.AuthorizationOrigin |
| `@udibo/oauth2/client` | `createDpopProof` | DpopKey.CreateProof |
| `@udibo/oauth2/client` | `DpopKey` | DpopKey |
| `@udibo/oauth2/client` | `DpopProofClaims` | DpopTarget |
| `@udibo/oauth2/client` | `generateDpopKey` | DpopKey.Generate |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | MemoryDiscoveryCache.MemoryDiscoveryCache |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_TTL_MS` | MemoryDiscoveryCache.MemoryDiscoveryCache |
| `@udibo/oauth2/client` | `DiscoveryCache` | IDiscoveryCache |
| `@udibo/oauth2/client` | `DiscoveryCacheEntry` | DiscoveryCacheEntry |
| `@udibo/oauth2/client` | `MemoryDiscoveryCache` | MemoryDiscoveryCache |
| `@udibo/oauth2/client` | `MemoryDiscoveryCacheOptions` | MemoryDiscoveryCache |
| `@udibo/oauth2/client` | `AuthenticatedEvent` | ClientEventArgs.Authenticated |
| `@udibo/oauth2/client` | `ErrorEvent` | ClientEventArgs.Failed |
| `@udibo/oauth2/client` | `LoggedOutEvent` | ClientEventArgs.LoggedOut |
| `@udibo/oauth2/client` | `OAuth2ClientEvent` | ClientEventArgs |
| `@udibo/oauth2/client` | `OAuth2ClientEventListener` | `System.EventHandler<ClientEventArgs>` subscribed to DirectClient.SessionChanged |
| `@udibo/oauth2/client` | `TokenRefreshedEvent` | ClientEventArgs.TokenRefreshed |
| `@udibo/oauth2/client` | `AuthRequestRecord` | AuthRequestRecord |
| `@udibo/oauth2/client` | `AuthRequestStorage` | IAuthRequestStorage |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorage` | MemoryAuthRequestStorage |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorageOptions` | MemoryAuthRequestStorage |
| `@udibo/oauth2/client` | `MemoryRefreshTokenStorage` | MemoryRefreshTokenStorage |
| `@udibo/oauth2/client` | `MemoryTokenStorage` | MemoryTokenStorage |
| `@udibo/oauth2/client` | `RefreshTokenStorage` | IRefreshTokenStorage |
| `@udibo/oauth2/client` | `restoreAuthRequestRecord` | StoredAuthRequestRecord.Restore |
| `@udibo/oauth2/client` | `restoreTokenBundle` | StoredTokenBundle.Restore |
| `@udibo/oauth2/client` | `StoredAuthRequestRecord` | StoredAuthRequestRecord |
| `@udibo/oauth2/client` | `storedAuthRequestRecord` | AuthRequestRecord.ToStored |
| `@udibo/oauth2/client` | `StoredTokenBundle` | StoredTokenBundle |
| `@udibo/oauth2/client` | `storedTokenBundle` | TokenBundle.ToStored |
| `@udibo/oauth2/client` | `TokenBundle` | TokenBundle |
| `@udibo/oauth2/client` | `TokenStorage` | ITokenStorage |
| `@udibo/oauth2/client` | `isSecretPlaceholder` | Secret.Placeholder |
| `@udibo/oauth2/client` | `Secret` | Secret |
| `@udibo/oauth2/client` | `SECRET_PLACEHOLDER` | Secret.Placeholder |
| `@udibo/oauth2/client` | `SecretInput` | Secret |
| `@udibo/oauth2/client` | `checkPermissions` | PermissionChecker.CheckPermissionsAsync |
| `@udibo/oauth2/client` | `CheckPermissionsOptions` | CheckPermissionsOptions |
| `@udibo/oauth2/client` | `CheckPermissionsResult` | CheckPermissionsResult |
| `@udibo/oauth2/client` | `CheckResource` | CheckResource |
| `@udibo/oauth2/client` | `Authorization` | Authorization |
| `@udibo/oauth2/client` | `authorizationFromClaims` | Authorization.Authorization |
| `@udibo/oauth2/client` | `OrganizationContext` | Authorization |
| `@udibo/oauth2/client` | `OrganizationMatch` | RequireConditions |
| `@udibo/oauth2/client` | `OrganizationRequirement` | RequireConditions |
| `@udibo/oauth2/client` | `isLocalOAuth2Error` | OAuth2Exception |
| `@udibo/oauth2/client` | `isOAuth2Error` | Pattern match OAuth2Exception or UpstreamOAuth2Exception. Only the former may cross the local boundary. |
| `@udibo/oauth2/client` | `isUpstreamOAuth2Error` | UpstreamOAuth2Exception |
| `@udibo/oauth2/client` | `OAuth2Error` | OAuth2Exception |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorage` | IndexedDB is a browser API. Use IRefreshTokenStorage on the server. |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorageOptions` | Configuration for browser-only IndexedDB. |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorage` | Browser sessionStorage belongs to the JavaScript client. |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorageOptions` | Configuration for browser-only sessionStorage. |
| `@udibo/oauth2/identity` | `DEFAULT_PBKDF2_ITERATIONS` | Identity.PasswordIdentityService.PasswordIdentityService |
| `@udibo/oauth2/identity` | `generateSalt` | Identity.PasswordIdentityService.GenerateSalt |
| `@udibo/oauth2/identity` | `hashPassword` | PasswordDerivation.Pbkdf2 |
| `@udibo/oauth2/identity` | `LEGACY_PBKDF2_ITERATIONS` | Identity.PasswordIdentityService.LegacyIterations |
| `@udibo/oauth2/identity` | `PasswordCredential` | Identity.PasswordCredential |
| `@udibo/oauth2/identity` | `PasswordHasher` | Identity.IPasswordHasher |
| `@udibo/oauth2/identity` | `PasswordHashParams` | Identity.PasswordHashParams |
| `@udibo/oauth2/identity` | `PasswordIdentityService` | Identity.PasswordIdentityService |
| `@udibo/oauth2/identity` | `PasswordIdentityServiceOptions` | Identity.PasswordIdentityService |
| `@udibo/oauth2/identity` | `PBKDF2_SHA256` | Identity.PasswordIdentityService.Algorithm |
| `@udibo/oauth2/identity` | `verifyPassword` | Identity.PasswordIdentityService.VerifyAsync |
| `@udibo/oauth2/identity` | `classifyIdentifier` | Identity.Identifiers.Classify |
| `@udibo/oauth2/identity` | `createIdentifierResolver` | `Identity.IdentifierResolver<TUser>.ResolveAsync` |
| `@udibo/oauth2/identity` | `IdentifierKind` | Identity.IdentifierKind |
| `@udibo/oauth2/identity` | `IdentifierLookups` | `Identity.IdentifierResolver<TUser>` |
| `@udibo/oauth2/identity` | `CreatedToken` | Identity.CreatedToken |
| `@udibo/oauth2/identity` | `CreateTokenOptions` | Identity.TokenFlowService.CreateAsync |
| `@udibo/oauth2/identity` | `MemoryTokenFlowStore` | Identity.MemoryTokenFlowStore |
| `@udibo/oauth2/identity` | `ResolvedToken` | Identity.TokenStatus.Valid |
| `@udibo/oauth2/identity` | `TokenFlowRecord` | Identity.TokenFlowRecord |
| `@udibo/oauth2/identity` | `TokenFlowService` | Identity.TokenFlowService |
| `@udibo/oauth2/identity` | `TokenFlowServiceOptions` | Identity.TokenFlowService |
| `@udibo/oauth2/identity` | `TokenFlowStore` | Identity.ITokenFlowStore |
| `@udibo/oauth2/identity` | `TokenPurpose` | Identity.TokenPurpose |
| `@udibo/oauth2/identity` | `TokenStatus` | Identity.TokenStatus |
| `@udibo/oauth2/identity` | `buildResetUrl` | Identity.DeliveryMessage.BuildUrl |
| `@udibo/oauth2/identity` | `buildSignInUrl` | Identity.DeliveryMessage.BuildUrl |
| `@udibo/oauth2/identity` | `buildTokenUrl` | Identity.DeliveryMessage.BuildTokenUrl |
| `@udibo/oauth2/identity` | `buildUnlockUrl` | Identity.DeliveryMessage.BuildUrl |
| `@udibo/oauth2/identity` | `buildVerificationUrl` | Identity.DeliveryMessage.BuildUrl |
| `@udibo/oauth2/identity` | `CodeDeliveryHook` | `Identity.IdentityServiceOptions<TUser>.SendCodeAsync` |
| `@udibo/oauth2/identity` | `CodeDeliveryMessage` | Identity.CodeDeliveryMessage |
| `@udibo/oauth2/identity` | `DeliveryHook` | Identity.IdentityMail.SendAsync |
| `@udibo/oauth2/identity` | `DeliveryHooks` | Identity.IdentityMail |
| `@udibo/oauth2/identity` | `DeliveryMessage` | Identity.DeliveryMessage |
| `@udibo/oauth2/identity` | `createSignInLinkBinding` | Identity.SignInLinkBinding.Create |
| `@udibo/oauth2/identity` | `SIGN_IN_LINK_BINDING_PARAM` | Identity.SignInLinkBinding.Parameter |
| `@udibo/oauth2/identity` | `SignInLinkBinding` | Identity.SignInLinkBinding |
| `@udibo/oauth2/identity` | `verifySignInLinkBinding` | Identity.SignInLinkBinding.Verify |
| `@udibo/oauth2/identity` | `isRecentlyAuthenticated` | Identity.IdentitySessions.IsRecentlyAuthenticated |
| `@udibo/oauth2/identity` | `ListableSessionService` | Identity.IListableSessionService |
| `@udibo/oauth2/identity` | `RevocableSessionService` | Identity.IRevocableSessionService |
| `@udibo/oauth2/identity` | `SessionSummary` | Identity.SessionSummary |
| `@udibo/oauth2/identity` | `supportsSessionListing` | Identity.IListableSessionService |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkOptions` | `Identity.IdentityService<TUser>.ConsumeSignInLinkAsync` |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkResult` | Identity.LinkResult |
| `@udibo/oauth2/identity` | `IdentityRateLimiters` | `Identity.IdentityServiceOptions<TUser>.MailLimiters` |
| `@udibo/oauth2/identity` | `IdentityService` | `Identity.IdentityService<TUser>` |
| `@udibo/oauth2/identity` | `IdentityServiceOptions` | `Identity.IdentityServiceOptions<TUser>` |
| `@udibo/oauth2/identity` | `IdentityUser` | IUser |
| `@udibo/oauth2/identity` | `IdentityUserStore` | `Identity.IIdentityUserStore<TUser>` |
| `@udibo/oauth2/identity` | `ReplaceCredentialBinding` | Identity.ILegacyCredentialStore.UpgradeCredentialAsync |
| `@udibo/oauth2/identity` | `UnlockAccountResult` | Identity.LinkResult |
| `@udibo/oauth2/identity` | `VerifyEmailInput` | `Identity.IdentityService<TUser>.VerifyEmailAsync` |
| `@udibo/oauth2/identity` | `VerifyEmailResult` | Identity.LinkResult |
| `@udibo/oauth2/identity` | `VerifySignInCodeResult` | `Identity.IdentityService<TUser>.VerifySignInCodeAsync` |
| `@udibo/oauth2/identity` | `EmailOtpService` | Identity.EmailOtpService |
| `@udibo/oauth2/identity` | `EmailOtpServiceOptions` | Identity.EmailOtpService |
| `@udibo/oauth2/identity` | `MemoryOtpStore` | Identity.MemoryOtpStore |
| `@udibo/oauth2/identity` | `OtpRecord` | Identity.OtpRecord |
| `@udibo/oauth2/identity` | `OtpStore` | Identity.IOtpStore |
| `@udibo/oauth2/identity` | `RequestedOtp` | Identity.RequestedOtp |
| `@udibo/oauth2/identity` | `RequestOtpOptions` | Identity.EmailOtpService.RequestAsync |
| `@udibo/oauth2/identity` | `VerifyOtpOptions` | Identity.EmailOtpService.VerifyAsync |
| `@udibo/oauth2/identity` | `VerifyOtpResult` | Identity.VerifyOtpResult |
| `@udibo/oauth2/identity` | `DefaultAccountLockout` | Identity.DefaultAccountLockout |
| `@udibo/oauth2/identity` | `AccountLockout` | Identity.IAccountLockout |
| `@udibo/oauth2/identity` | `AccountLockoutOptions` | Identity.DefaultAccountLockout |
| `@udibo/oauth2/identity` | `LockoutFailureResult` | Identity.LockoutStatus |
| `@udibo/oauth2/identity` | `LockoutRecord` | Identity.LockoutRecord |
| `@udibo/oauth2/identity` | `LockoutStatus` | Identity.LockoutStatus |
| `@udibo/oauth2/identity` | `LockoutStore` | Identity.ILockoutStore |
| `@udibo/oauth2/identity` | `MemoryLockoutStore` | Identity.MemoryLockoutStore |
| `@udibo/oauth2/identity` | `MemoryLockoutStoreOptions` | Identity.MemoryLockoutStore |
| `@udibo/oauth2/identity` | `IdentityEvent` | Identity.IdentityEvent |
| `@udibo/oauth2/identity` | `IdentityEventHook` | `Identity.IdentityServiceOptions<TUser>.OnEventAsync` |
| `@udibo/oauth2/identity` | `SignInCodeFailureReason` | Identity.IdentityEvent.Reason |
| `@udibo/oauth2/identity` | `SignInFailureReason` | Identity.IdentityEvent.Reason |
| `@udibo/oauth2/identity` | `IdentityError` | Identity.IdentityException |
| `@udibo/oauth2/identity` | `IdentityErrorCode` | Identity.IdentityErrorCode |
| `@udibo/oauth2/identity` | `IdentityErrorOptions` | Identity.IdentityException |
| `@udibo/oauth2/identity` | `IdentityErrorStatus` | Identity.IdentityException.Status |
| `@udibo/oauth2/identity` | `identityErrorStatus` | Identity.IdentityException.StatusFor |
| `@udibo/oauth2/identity` | `isIdentityError` | Identity.IdentityException |
| `@udibo/oauth2/identity` | `MemoryRateLimitStore` | Identity.MemoryRateLimitStore |
| `@udibo/oauth2/identity` | `DefaultRateLimiter` | Identity.DefaultRateLimiter |
| `@udibo/oauth2/identity` | `RateLimiter` | Identity.IRateLimiter |
| `@udibo/oauth2/identity` | `RateLimiterOptions` | Identity.DefaultRateLimiter |
| `@udibo/oauth2/identity` | `RateLimitResult` | Identity.RateLimitResult |
| `@udibo/oauth2/identity` | `RateLimitStore` | Identity.IRateLimitStore |
| `@udibo/oauth2/identity` | `CaptchaOutcome` | Identity.CaptchaOutcome |
| `@udibo/oauth2/identity` | `CaptchaProvider` | Identity.CaptchaProvider |
| `@udibo/oauth2/identity` | `CaptchaVerifyContext` | Identity.CaptchaVerifyContext |
| `@udibo/oauth2/identity` | `CaptchaVerifyResult` | Identity.CaptchaVerifyResult |
| `@udibo/oauth2/identity` | `verifyCaptcha` | Identity.Captcha.VerifyAsync |
| `@udibo/oauth2/identity` | `VerifyCaptchaOptions` | Identity.Captcha.VerifyAsync |
| `@udibo/oauth2/identity` | `assertPasswordPolicy` | Identity.PasswordPolicy.AssertAsync |
| `@udibo/oauth2/identity` | `checkPasswordPolicy` | Identity.PasswordPolicy.CheckAsync |
| `@udibo/oauth2/identity` | `PasswordPolicy` | Identity.PasswordPolicy |
| `@udibo/oauth2/identity` | `PasswordPolicyResult` | Identity.PasswordPolicyResult |
| `@udibo/oauth2/identity` | `BreachedPasswordOptions` | Identity.BreachedPasswordOptions |
| `@udibo/oauth2/identity` | `breachedPasswordValidator` | Identity.BreachedPasswordValidator |
| `@udibo/oauth2/identity/external` | `ExternalAuthError` | Identity.ExternalAuthException |
| `@udibo/oauth2/identity/external` | `ExternalAuthErrorCode` | Identity.ExternalAuthErrorCode |
| `@udibo/oauth2/identity/external` | `isExternalAuthError` | Identity.ExternalAuthException |
| `@udibo/oauth2/identity/external` | `ExternalAuthorizationUrlInput` | Identity.IExternalProvider.BuildAuthorizationUrlAsync |
| `@udibo/oauth2/identity/external` | `ExternalAuthTransient` | Identity.ExternalAuthTransient |
| `@udibo/oauth2/identity/external` | `ExternalConnection` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `ExternalConnectionProvider` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `ExternalProfile` | Identity.ExternalProfile |
| `@udibo/oauth2/identity/external` | `ExternalProfileInput` | Identity.IExternalProvider.FetchProfileAsync |
| `@udibo/oauth2/identity/external` | `ExternalProvider` | Identity.IExternalProvider |
| `@udibo/oauth2/identity/external` | `ExternalTokens` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `restoreExternalAuthTransient` | Identity.StoredExternalAuthTransient.Restore |
| `@udibo/oauth2/identity/external` | `StoredExternalAuthTransient` | Identity.StoredExternalAuthTransient |
| `@udibo/oauth2/identity/external` | `storedExternalAuthTransient` | Identity.ExternalAuthTransient.ToStored |
| `@udibo/oauth2/identity/external` | `DEFAULT_MAX_TRANSIENT_AGE_MS` | Identity.ExternalAuthFlow.ExternalAuthFlow |
| `@udibo/oauth2/identity/external` | `ExternalAuthFinishInput` | Identity.ExternalAuthFlow.FinishAsync |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlow` | Identity.ExternalAuthFlow |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlowOptions` | Identity.ExternalAuthFlow |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartInput` | Identity.ExternalAuthFlow.StartAsync |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartResult` | Identity.ExternalAuthStartResult |
| `@udibo/oauth2/identity/external` | `oidcProvider` | Identity.OidcProvider |
| `@udibo/oauth2/identity/external` | `OidcProviderOptions` | Identity.OidcProviderOptions |
| `@udibo/oauth2/identity/external` | `AzpPolicy` | Identity.AzpPolicy |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | MemoryDiscoveryCache.MemoryDiscoveryCache |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_TTL_MS` | MemoryDiscoveryCache.MemoryDiscoveryCache |
| `@udibo/oauth2/identity/external` | `DiscoveryCache` | IDiscoveryCache |
| `@udibo/oauth2/identity/external` | `DiscoveryCacheEntry` | DiscoveryCacheEntry |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCache` | MemoryDiscoveryCache |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCacheOptions` | MemoryDiscoveryCache |
| `@udibo/oauth2/identity/external` | `googleProvider` | Identity.ExternalProviders.Google |
| `@udibo/oauth2/identity/external` | `GoogleProviderOptions` | Identity.SocialProviderOptions |
| `@udibo/oauth2/identity/external` | `githubProvider` | Identity.ExternalProviders.GitHub |
| `@udibo/oauth2/identity/external` | `GithubProviderOptions` | Identity.SocialProviderOptions |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapper` | Identity.OAuth2ProfileMapper |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapping` | Identity.OAuth2ProfileMapping |
| `@udibo/oauth2/identity/external` | `oauth2Provider` | Identity.OAuth2Provider |
| `@udibo/oauth2/identity/external` | `OAuth2ProviderOptions` | Identity.OAuth2ProviderOptions |
| `@udibo/oauth2/identity/external` | `OAuth2TokenResult` | Identity.OAuth2TokenResult |
| `@udibo/oauth2/identity/external` | `discordProvider` | Identity.ExternalProviders.Discord |
| `@udibo/oauth2/identity/external` | `DiscordProviderOptions` | Identity.SocialProviderOptions |
| `@udibo/oauth2/identity/external` | `microsoftProvider` | Identity.ExternalProviders.Microsoft |
| `@udibo/oauth2/identity/external` | `MicrosoftProviderOptions` | Identity.SocialProviderOptions |
| `@udibo/oauth2/identity/external` | `appleProvider` | Identity.ExternalProviders.Apple |
| `@udibo/oauth2/identity/external` | `AppleProviderOptions` | Identity.AppleProviderOptions |
| `@udibo/oauth2/identity/external` | `APPLE_AUDIENCE` | Identity.AppleClientSecretOptions.Audience |
| `@udibo/oauth2/identity/external` | `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | Identity.AppleClientSecretOptions.MaxLifetimeSeconds |
| `@udibo/oauth2/identity/external` | `AppleClientSecretFactory` | Identity.AppleClientSecretFactory |
| `@udibo/oauth2/identity/external` | `AppleClientSecretOptions` | Identity.AppleClientSecretOptions |
| `@udibo/oauth2/identity/external` | `createAppleClientSecretFactory` | Identity.AppleClientSecretFactory |
| `@udibo/oauth2/identity/external` | `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | Identity.AppleClientSecretOptions.LifetimeSeconds |
| `@udibo/oauth2/identity/external` | `generateAppleClientSecret` | Identity.AppleClientSecretFactory.GenerateAsync |
| `@udibo/oauth2/identity/mfa` | `buildOtpauthUri` | Identity.Totp.BuildEnrollmentUri |
| `@udibo/oauth2/identity/mfa` | `decodeTotpSecret` | Identity.Totp.DecodeSecret |
| `@udibo/oauth2/identity/mfa` | `GeneratedTotpSecret` | Identity.Totp.GenerateSecret |
| `@udibo/oauth2/identity/mfa` | `generateTotpCode` | Identity.Totp.GenerateCode |
| `@udibo/oauth2/identity/mfa` | `GenerateTotpCodeOptions` | Identity.Totp.GenerateCode |
| `@udibo/oauth2/identity/mfa` | `generateTotpSecret` | Identity.Totp.GenerateSecret |
| `@udibo/oauth2/identity/mfa` | `OtpauthUriOptions` | Identity.Totp.BuildEnrollmentUri |
| `@udibo/oauth2/identity/mfa` | `TotpAlgorithm` | Identity.TotpAlgorithm |
| `@udibo/oauth2/identity/mfa` | `TotpVerification` | Identity.Totp.Verify |
| `@udibo/oauth2/identity/mfa` | `verifyTotpCode` | Identity.Totp.Verify |
| `@udibo/oauth2/identity/mfa` | `VerifyTotpCodeOptions` | Identity.Totp.Verify |
| `@udibo/oauth2/identity/mfa` | `GeneratedRecoveryCodes` | Identity.RecoveryCodes |
| `@udibo/oauth2/identity/mfa` | `generateRecoveryCodes` | Identity.RecoveryCodes.Generate |
| `@udibo/oauth2/identity/mfa` | `GenerateRecoveryCodesOptions` | Identity.RecoveryCodes.Generate |
| `@udibo/oauth2/identity/mfa` | `hashRecoveryCode` | Identity.RecoveryCodes.Hash |
| `@udibo/oauth2/identity/mfa` | `normalizeRecoveryCode` | Identity.RecoveryCodes.Normalize |
| `@udibo/oauth2/identity/mfa` | `RECOVERY_CODE_LENGTH` | Identity.RecoveryCodes.Length |
| `@udibo/oauth2/identity/mfa` | `RecoveryCodeVerification` | Identity.RecoveryCodes.Verify |
| `@udibo/oauth2/identity/mfa` | `verifyRecoveryCode` | Identity.RecoveryCodes.Verify |
| `@udibo/oauth2/identity/mfa` | `VerifyRecoveryCodeOptions` | Identity.RecoveryCodes.Verify |
| `@udibo/oauth2/identity/mfa` | `MemoryMfaStore` | Identity.MemoryMfaStore |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentConfirmation` | Identity.MfaEnrollmentConfirmation |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStart` | Identity.MfaEnrollmentStart |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStatus` | Identity.MfaEnrollmentStatus |
| `@udibo/oauth2/identity/mfa` | `MfaService` | Identity.MfaService |
| `@udibo/oauth2/identity/mfa` | `MfaServiceOptions` | Identity.MfaOptions |
| `@udibo/oauth2/identity/mfa` | `MfaStore` | Identity.IMfaStore |
| `@udibo/oauth2/identity/mfa` | `MfaTotpOptions` | Identity.MfaOptions |
| `@udibo/oauth2/identity/mfa` | `MfaTotpRecord` | Identity.MfaTotpRecord |
| `@udibo/oauth2/identity/mfa` | `MfaVerification` | Identity.MfaVerification |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyFailureReason` | Identity.MfaVerification |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyOptions` | Identity.MfaMethod |
| `@udibo/oauth2/identity/mfa` | `StartEnrollmentOptions` | Identity.MfaService.StartEnrollmentAsync |
| `@udibo/oauth2/identity/passkeys` | `DEFAULT_PASSKEY_ALGORITHMS` | Identity.PasskeyServiceOptions.Algorithms |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyAuthenticationOptions` | Identity.PasskeyService.FinishAuthenticationAsync |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyRegistrationOptions` | Identity.PasskeyService.FinishRegistrationAsync |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyChallengeStore` | Identity.MemoryPasskeyChallengeStore |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyStore` | Identity.MemoryPasskeyStore |
| `@udibo/oauth2/identity/passkeys` | `Passkey` | Identity.Passkey |
| `@udibo/oauth2/identity/passkeys` | `PASSKEY_AMR` | Identity.PasskeyService.AuthenticationMethodReference |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAddResult` | Identity.PasskeyAddResult |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAlgorithm` | Identity.PasskeyAlgorithm |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationOptions` | Identity.PasskeyCeremony.Options |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationResponse` | Identity.PasskeyService.FinishAuthenticationAsync |
| `@udibo/oauth2/identity/passkeys` | `PasskeyCeremony` | Identity.PasskeyCeremony |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallenge` | Identity.PasskeyChallenge |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallengeStore` | Identity.IPasskeyChallengeStore |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistration` | Identity.PasskeyResult |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationFailureReason` | Identity.PasskeyFailure |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationOptions` | Identity.PasskeyCeremony.Options |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationResponse` | Identity.PasskeyService.FinishRegistrationAsync |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRelyingParty` | Identity.PasskeyRelyingParty |
| `@udibo/oauth2/identity/passkeys` | `PasskeyService` | Identity.PasskeyService |
| `@udibo/oauth2/identity/passkeys` | `PasskeyServiceOptions` | Identity.PasskeyServiceOptions |
| `@udibo/oauth2/identity/passkeys` | `PasskeyStore` | Identity.IPasskeyStore |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUse` | Identity.PasskeyUse |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUser` | Identity.PasskeyUser |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUserVerification` | Identity.PasskeyServiceOptions.RequireUserVerification |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerification` | Identity.PasskeyResult |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerifyFailureReason` | Identity.PasskeyFailure |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyAuthenticationOptions` | Identity.PasskeyService.StartAuthenticationAsync |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyRegistrationOptions` | Identity.PasskeyService.StartRegistrationAsync |
| `@udibo/oauth2/identity/migration` | `LegacyPasswordVerifier` | Identity.ILegacyPasswordVerifier |
| `@udibo/oauth2/identity/migration` | `PasswordNotCheckedError` | Identity.PasswordNotCheckedException |
| `@udibo/oauth2/identity/migration` | `findLegacyVerifier` | Identity.LegacyPasswordVerifier.Find |
| `@udibo/oauth2/identity/migration` | `verifyLegacyPassword` | Identity.LegacyPasswordVerifier.VerifyLegacyPasswordAsync |
| `@udibo/oauth2/identity/migration` | `PhcHash` | Identity.PhcHash |
| `@udibo/oauth2/identity/migration` | `parsePhc` | Identity.PhcHash.Parse |
| `@udibo/oauth2/identity/migration` | `Pbkdf2VerifierOptions` | Identity.LegacyPasswordVerifier.Pbkdf2 |
| `@udibo/oauth2/identity/migration` | `pbkdf2Verifier` | Identity.LegacyPasswordVerifier.Pbkdf2 |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerConstructor` | ResourceServerOptions |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServer` | AspNetCore.ResourceAuthentication |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerVariables` | ASP.NET Core sets HttpContext.User to the authenticated ClaimsPrincipal. |
| `@udibo/oauth2/hono/resource-server` | `OAUTH2_CONTEXT_KEY` | ASP.NET Core uses HttpContext.User without a string key. |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthenticateUserFn` | `AuthorizationServices<TClient, TUser>.AuthenticateUserAsync` |
| `@udibo/oauth2/hono/authorization-server` | `HonoHandleConsentFn` | `AuthorizationServices<TClient, TUser>.HandleConsentAsync` |
| `@udibo/oauth2/hono/authorization-server` | `HonoRoutesOptions` | AspNetCore.AuthorizationRouting.MapUdiboOAuth2AuthorizationServer |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizeHandlerOptions` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServerConstructor` | `AuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServer` | AspNetCore.AuthorizationRouting |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutSubject` | LogoutCriteria |
| `@udibo/oauth2/hono/bff` | `BffCallbackError` | BffCallbackError |
| `@udibo/oauth2/hono/bff` | `HonoBff` | Bff |
| `@udibo/oauth2/hono/bff` | `HonoBffBackchannelOptions` | BffBackchannelOptions |
| `@udibo/oauth2/hono/bff` | `HonoBffCookieOptions` | BffCookieOptions |
| `@udibo/oauth2/hono/bff` | `HonoBffCsrfOptions` | BffOptions |
| `@udibo/oauth2/hono/bff` | `HonoBffOptions` | BffOptions |
| `@udibo/oauth2/hono/bff` | `HonoBffPaths` | BffPaths |
| `@udibo/oauth2/hono/bff` | `HonoBffResourceServer` | Bff.ProtectAsync |
| `@udibo/oauth2/hono/bff` | `SessionCookieTooLargeError` | SessionCookieTooLargeException |
| `@udibo/oauth2/hono/bff` | `AuthRequestCookieOptions` | BffCookieOptions |
| `@udibo/oauth2/hono/bff` | `AuthRequestStorageFactory` | IAuthRequestStorage |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorage` | EncryptedCookieAuthRequestStorage |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorageOptions` | EncryptedCookieAuthRequestStorage |
| `@udibo/oauth2/hono/bff` | `MemoryAuthRequestStorageFactory` | MemoryAuthRequestStorage |
| `@udibo/oauth2/hono/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | BffProxyOptions.ForwardHeaders |
| `@udibo/oauth2/hono/bff` | `HonoBffProxyOptions` | BffProxyOptions |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutStore` | IBackchannelLogoutStore |
| `@udibo/oauth2/hono/bff` | `BoundedSessionStore` | IBoundedSessionStore |
| `@udibo/oauth2/hono/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | BffOptions.SessionMaxAge |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStore` | EncryptedCookieSessionStore |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStoreOptions` | EncryptedCookieSessionStore |
| `@udibo/oauth2/hono/bff` | `matchesLogout` | LogoutCriteria.Matches |
| `@udibo/oauth2/hono/bff` | `MemorySessionStore` | MemorySessionStore |
| `@udibo/oauth2/hono/bff` | `MemorySessionStoreOptions` | MemorySessionStore |
| `@udibo/oauth2/hono/bff` | `RefreshLease` | IRefreshLease |
| `@udibo/oauth2/hono/bff` | `RefreshLockStore` | IRefreshLockStore |
| `@udibo/oauth2/hono/bff` | `restoreSessionData` | StoredSessionData.Restore |
| `@udibo/oauth2/hono/bff` | `SessionData` | SessionData |
| `@udibo/oauth2/hono/bff` | `SessionStore` | ISessionStore |
| `@udibo/oauth2/hono/bff` | `sessionStoreMaxAgeMs` | IBoundedSessionStore.MaxAge |
| `@udibo/oauth2/hono/bff` | `StoredSessionData` | StoredSessionData |
| `@udibo/oauth2/hono/bff` | `storedSessionData` | SessionData.ToStored |
| `@udibo/oauth2/hono/bff` | `supportsBackchannelLogout` | IBackchannelLogoutStore |
| `@udibo/oauth2/hono/bff/testing` | `CreateTestSessionOptions` | SessionData |
| `@udibo/oauth2/hono/bff/testing` | `createTestSession` | Testing.BffTestSessions.CreateAsync |
| `@udibo/oauth2/hono/bff/testing` | `CreateAuthenticatedTestSessionOptions` | Testing.BffTestSessions |
| `@udibo/oauth2/hono/bff/testing` | `createAuthenticatedTestSession` | Testing.BffTestSessions.CreateAuthenticatedAsync |
| `@udibo/oauth2/hono/bff/testing` | `forceTokenExpiry` | Testing.BffTestSessions.ForceTokenExpiryAsync |
| `@udibo/oauth2/hono/bff/testing` | `readTestSession` | Testing.BffTestSessions.ReadAsync |
| `@udibo/oauth2/hono/bff/testing` | `SessionStoreContractOptions` | Testing.Contracts.SessionStoreFixture |
| `@udibo/oauth2/hono/bff/testing` | `runSessionStoreContractTests` | Testing.Contracts.SessionStoreContracts.Cases |
| `@udibo/oauth2/hono/identity` | `HonoIdentityPaths` | `Identity.IdentityRoutes<TUser>.Paths` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityCsrfOptions` | `Identity.IdentityRouteOptions<TUser>` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityOptions` | `Identity.IdentityRouteOptions<TUser>` |
| `@udibo/oauth2/hono/identity` | `honoIdentityRoutes` | AspNetCore.IdentityRouting.MapUdiboOAuth2Identity |
| `@udibo/oauth2/hono/log` | `redactedRequestTarget` | AspNetCore.RequestLogging.RedactedRequestTarget |
| `@udibo/oauth2/hono/log` | `requestLogger` | AspNetCore.RequestLogging.UseUdiboOAuth2RequestLogging |
| `@udibo/oauth2/express/bff` | `AuthRequestStorageFactory` | IAuthRequestStorage |
| `@udibo/oauth2/express/bff` | `EncryptedCookieAuthRequestStorage` | EncryptedCookieAuthRequestStorage |
| `@udibo/oauth2/express/bff` | `MemoryAuthRequestStorageFactory` | MemoryAuthRequestStorage |
| `@udibo/oauth2/express/bff` | `ExpressBffResourceServer` | Bff.ProtectAsync |
| `@udibo/oauth2/express/bff` | `ExpressBffOptions` | BffOptions |
| `@udibo/oauth2/express/bff` | `ExpressBff` | Bff |
| `@udibo/oauth2/express/bff` | `ExpressRequest` | Microsoft.AspNetCore.Http.HttpRequest |
| `@udibo/oauth2/express/bff` | `ExpressResponse` | Microsoft.AspNetCore.Http.HttpResponse |
| `@udibo/oauth2/express/bff` | `ExpressMiddleware` | Microsoft.AspNetCore.Http.RequestDelegate |
| `@udibo/oauth2/express/bff` | `ExpressBffCookieOptions` | BffCookieOptions |
| `@udibo/oauth2/express/bff` | `ExpressBffPaths` | BffPaths |
| `@udibo/oauth2/express/bff` | `ExpressBffCsrfOptions` | BffOptions |
| `@udibo/oauth2/express/bff` | `ExpressBffBackchannelOptions` | BffBackchannelOptions |
| `@udibo/oauth2/express/bff` | `BffCallbackError` | BffCallbackError |
| `@udibo/oauth2/express/bff` | `BackchannelLogoutSubject` | LogoutCriteria |
| `@udibo/oauth2/express/bff` | `SessionCookieTooLargeError` | SessionCookieTooLargeException |
| `@udibo/oauth2/express/bff` | `AuthRequestCookieOptions` | BffCookieOptions |
| `@udibo/oauth2/express/bff` | `EncryptedCookieAuthRequestStorageOptions` | EncryptedCookieAuthRequestStorage |
| `@udibo/oauth2/express/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | BffProxyOptions.ForwardHeaders |
| `@udibo/oauth2/express/bff` | `ExpressBffProxyOptions` | BffProxyOptions |
| `@udibo/oauth2/express/bff` | `BackchannelLogoutStore` | IBackchannelLogoutStore |
| `@udibo/oauth2/express/bff` | `BoundedSessionStore` | IBoundedSessionStore |
| `@udibo/oauth2/express/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | BffOptions.SessionMaxAge |
| `@udibo/oauth2/express/bff` | `EncryptedCookieSessionStore` | EncryptedCookieSessionStore |
| `@udibo/oauth2/express/bff` | `EncryptedCookieSessionStoreOptions` | EncryptedCookieSessionStore |
| `@udibo/oauth2/express/bff` | `matchesLogout` | LogoutCriteria.Matches |
| `@udibo/oauth2/express/bff` | `MemorySessionStore` | MemorySessionStore |
| `@udibo/oauth2/express/bff` | `MemorySessionStoreOptions` | MemorySessionStore |
| `@udibo/oauth2/express/bff` | `RefreshLease` | IRefreshLease |
| `@udibo/oauth2/express/bff` | `RefreshLockStore` | IRefreshLockStore |
| `@udibo/oauth2/express/bff` | `restoreSessionData` | StoredSessionData.Restore |
| `@udibo/oauth2/express/bff` | `SessionData` | SessionData |
| `@udibo/oauth2/express/bff` | `SessionStore` | ISessionStore |
| `@udibo/oauth2/express/bff` | `sessionStoreMaxAgeMs` | IBoundedSessionStore.MaxAge |
| `@udibo/oauth2/express/bff` | `StoredSessionData` | StoredSessionData |
| `@udibo/oauth2/express/bff` | `storedSessionData` | SessionData.ToStored |
| `@udibo/oauth2/express/bff` | `supportsBackchannelLogout` | IBackchannelLogoutStore |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServerConstructor` | ResourceServerOptions |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServer` | AspNetCore.ResourceAuthentication |
| `@udibo/oauth2/express/resource-server` | `ExpressMiddleware` | Microsoft.AspNetCore.Http.RequestDelegate |
| `@udibo/oauth2/express/resource-server` | `ExpressNextFunction` | ASP.NET Core supplies the next RequestDelegate. |
| `@udibo/oauth2/express/resource-server` | `ExpressRequest` | Microsoft.AspNetCore.Http.HttpRequest |
| `@udibo/oauth2/express/resource-server` | `ExpressResponse` | Microsoft.AspNetCore.Http.HttpResponse |
| `@udibo/oauth2/express/resource-server` | `OAUTH2_CONTEXT_KEY` | ASP.NET Core uses HttpContext.User without a string key. |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthenticateUserFn` | `AuthorizationServices<TClient, TUser>.AuthenticateUserAsync` |
| `@udibo/oauth2/express/authorization-server` | `ExpressHandleConsentFn` | `AuthorizationServices<TClient, TUser>.HandleConsentAsync` |
| `@udibo/oauth2/express/authorization-server` | `ExpressRoutesOptions` | AspNetCore.AuthorizationRouting.MapUdiboOAuth2AuthorizationServer |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizeHandlerOptions` | `AuthorizationServices<TClient, TUser>` |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServerConstructor` | `AuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServer` | AspNetCore.AuthorizationRouting |
| `@udibo/oauth2/express/authorization-server` | `ExpressMiddleware` | Microsoft.AspNetCore.Http.RequestDelegate |
| `@udibo/oauth2/express/authorization-server` | `ExpressNextFunction` | ASP.NET Core supplies the next RequestDelegate. |
| `@udibo/oauth2/express/authorization-server` | `ExpressRequest` | Microsoft.AspNetCore.Http.HttpRequest |
| `@udibo/oauth2/express/authorization-server` | `ExpressResponse` | Microsoft.AspNetCore.Http.HttpResponse |
| `@udibo/oauth2/react` | `OAuth2Context` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `OAuth2ContextValue` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `OAuth2State` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `OAuth2Provider` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `OAuth2ProviderProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `useBffClient` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `useDirectClient` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `useOAuth2` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `UseOAuth2Result` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `useAuthorization` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `RequireAuth` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `RequireAuthProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `OAuth2Callback` | React UI stays in TypeScript |
| `@udibo/oauth2/react` | `OAuth2CallbackProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `useAuthForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFieldProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormState` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormStatus` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `UseAuthFormOptions` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AccountActionHandler` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AccountActionResult` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormErrors` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormResult` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthSubmitHandler` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `BaseAuthFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `BaseClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `PasskeyOption` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SocialProvider` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SocialProvidersProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormClassNamesProvider` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `useAuthFormClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `AuthFormClassNamesProviderProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignInForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignInFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignInLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignInValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignUpForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignUpFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignUpLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SignUpValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `RequestPasswordResetForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `RequestPasswordResetFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `RequestPasswordResetLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `RequestPasswordResetValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ResetPasswordForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ResetPasswordFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ResetPasswordLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ResetPasswordValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaEnrollmentForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaEnrollmentData` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaEnrollmentFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaEnrollmentLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaEnrollmentValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaChallengeForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaChallengeFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaChallengeLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaChallengeMethod` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `MfaChallengeValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `UserMenu` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `UserMenuClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `UserMenuLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `UserMenuProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SessionList` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SessionListClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SessionListItem` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SessionListLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SessionListProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `SessionListState` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `LinkedAccounts` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `LinkedAccount` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `LinkedAccountsClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `LinkedAccountsLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `LinkedAccountsProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `LinkedAccountsState` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeys` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeyCreateHandler` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeyCreateInput` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeyCreateResult` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeyItem` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeyPermissionOption` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeysClassNames` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeysLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ApiKeysProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ChangePasswordForm` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ChangePasswordFormProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ChangePasswordLabels` | React UI stays in TypeScript |
| `@udibo/oauth2/react/components` | `ChangePasswordValues` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockOAuth2ClientState` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockOAuth2Controls` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockOAuth2Client` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockBffClient` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockDirectClient` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `createMockOAuth2Client` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `createMockBffClient` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `createMockDirectClient` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockOAuth2ProviderProps` | React UI stays in TypeScript |
| `@udibo/oauth2/react/testing` | `MockOAuth2Provider` | React UI stays in TypeScript |
| `@udibo/oauth2/testing` | `ManualClock` | Testing.ManualClock |
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeService` | `Testing.MemoryAuthorizationCodeService<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeServiceOptions` | `Testing.MemoryAuthorizationCodeService<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryClientService` | `Testing.MemoryClientService<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryClientServiceOptions` | `Testing.MemoryClientService<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationService` | `Testing.MemoryDeviceAuthorizationService<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationServiceOptions` | `Testing.MemoryDeviceAuthorizationService<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryTokenStore` | `Testing.MemoryTokenStore<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryTokenStoreOptions` | `Testing.MemoryTokenStore<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryUserService` | `Testing.MemoryUserService<TUser>` |
| `@udibo/oauth2/testing` | `MemoryUserServiceOptions` | `Testing.MemoryUserService<TUser>` |
| `@udibo/oauth2/testing` | `MemoryUserShape` | IUser |
| `@udibo/oauth2/testing` | `createMemoryAuthorizationServer` | `Testing.MemoryAuthorizationServer<TClient, TUser>` |
| `@udibo/oauth2/testing` | `CreateMemoryAuthorizationServerOptions` | `Testing.MemoryAuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerClientSeed` | `Testing.MemoryAuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerGrants` | `Testing.MemoryAuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerHarness` | `Testing.MemoryAuthorizationServer<TClient, TUser>` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerUserSeed` | `Testing.MemoryAuthorizationServerOptions<TClient, TUser>` |
| `@udibo/oauth2/testing` | `createFakeTenant` | Testing.FakeTenant |
| `@udibo/oauth2/testing` | `FakeTenant` | Testing.FakeTenant |
| `@udibo/oauth2/testing` | `FakeTenantClient` | Testing.FakeTenantClient |
| `@udibo/oauth2/testing` | `FakeTenantGrant` | Testing.FakeTenant.GrantResource |
| `@udibo/oauth2/testing` | `FakeTenantLinkedAccount` | Testing.FakeTenant.LinkAccount |
| `@udibo/oauth2/testing` | `FakeTenantMachinePermission` | Testing.FakeTenant.AddMachineClient |
| `@udibo/oauth2/testing` | `FakeTenantMembership` | Testing.FakeTenant.AddMember |
| `@udibo/oauth2/testing` | `FakeTenantOptions` | Testing.FakeTenant |
| `@udibo/oauth2/testing` | `FakeTenantOrganization` | Testing.FakeTenant.AddOrganization |
| `@udibo/oauth2/testing` | `FakeTenantOrganizationRole` | Testing.FakeTenant.AddRole |
| `@udibo/oauth2/testing` | `FakeTenantSignIn` | Testing.FakeTenant.SignInAsync |
| `@udibo/oauth2/testing` | `FakeTenantSubject` | Testing.FakeTenant.GrantResource |
| `@udibo/oauth2/testing` | `FakeTenantTokenRequest` | Testing.FakeTenant.IssueAccessTokenAsync |
| `@udibo/oauth2/testing` | `FakeTenantUser` | Testing.FakeTenant.AddUser |
| `@udibo/oauth2/testing` | `TestPasskeyAlgorithm` | Identity.PasskeyAlgorithm |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticateOptions` | Testing.TestPasskeyAuthenticateOptions |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticator` | Testing.TestPasskeyAuthenticator |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticatorOptions` | Testing.TestPasskeyAuthenticatorOptions |
| `@udibo/oauth2/testing` | `TestPasskeyCredential` | Testing.TestPasskeyCredential |
| `@udibo/oauth2/testing` | `TestPasskeyRegisterOptions` | Testing.TestPasskeyRegisterOptions |
| `@udibo/oauth2/testing/contract` | `runUserServiceContractTests` | Testing.Contracts.AccountContracts.Users |
| `@udibo/oauth2/testing/contract` | `UserServiceContractOptions` | `Testing.Contracts.UserFixture<TUser>` |
| `@udibo/oauth2/testing/contract` | `ClientServiceContractOptions` | `Testing.Contracts.ClientFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runClientServiceContractTests` | Testing.Contracts.AccountContracts.Clients |
| `@udibo/oauth2/testing/contract` | `ContractTokenStore` | `ITokenStore<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runTokenStoreContractTests` | Testing.Contracts.TokenContracts.Stores |
| `@udibo/oauth2/testing/contract` | `TokenStoreContractOptions` | `Testing.Contracts.TokenStoreFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runTokenGeneratorContractTests` | Testing.Contracts.IssuanceContracts.Generators |
| `@udibo/oauth2/testing/contract` | `runTokenPolicyContractTests` | Testing.Contracts.IssuanceContracts.Policies |
| `@udibo/oauth2/testing/contract` | `TokenGeneratorContractOptions` | `Testing.Contracts.IssuanceFixture<TService, TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `TokenPolicyContractOptions` | `Testing.Contracts.IssuanceFixture<TService, TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runTokenExchangeContractTests` | Testing.Contracts.TokenContracts.Exchanges |
| `@udibo/oauth2/testing/contract` | `TokenExchangeContractOptions` | `Testing.Contracts.BindingFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `DpopReplayStoreContractOptions` | Testing.Contracts.DpopReplayFixture |
| `@udibo/oauth2/testing/contract` | `DpopTokenStorageContractOptions` | `Testing.Contracts.BindingFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runDpopReplayStoreContractTests` | Testing.Contracts.DpopReplayContracts.Cases |
| `@udibo/oauth2/testing/contract` | `runDpopTokenStorageContractTests` | Testing.Contracts.TokenContracts.SenderBindings |
| `@udibo/oauth2/testing/contract` | `RotationTokenStore` | `IRefreshTokenStore<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runTokenRotationContractTests` | Testing.Contracts.RotationContracts.Cases |
| `@udibo/oauth2/testing/contract` | `TokenRotationBarriers` | Testing.Contracts.ClaimBarrier |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractOptions` | `Testing.Contracts.RotationFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractServices` | `Testing.Contracts.RotationHandle<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `CodeExchangeBarriers` | Testing.Contracts.ClaimBarrier |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractOptions` | `Testing.Contracts.ExchangeFixture<TClient, TUser, TService, TStore>` |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractServices` | `Testing.Contracts.ExchangeHandle<TService, TStore>` |
| `@udibo/oauth2/testing/contract` | `runCodeExchangeContractTests` | Testing.Contracts.ExchangeContracts.Codes |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeBarriers` | Testing.Contracts.ClaimBarrier |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractOptions` | `Testing.Contracts.ExchangeFixture<TClient, TUser, TService, TStore>` |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractServices` | `Testing.Contracts.ExchangeHandle<TService, TStore>` |
| `@udibo/oauth2/testing/contract` | `runDeviceCodeExchangeContractTests` | Testing.Contracts.ExchangeContracts.Devices |
| `@udibo/oauth2/testing/contract` | `runTokenReaderContractTests` | Testing.Contracts.TokenContracts.Readers |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractFixture` | `Testing.Contracts.TokenReaderFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractOptions` | `Testing.Contracts.TokenReaderFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `AuthorizationCodeServiceContractOptions` | `Testing.Contracts.AuthorizationCodeFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runAuthorizationCodeServiceContractTests` | Testing.Contracts.AuthorizationCodeContracts.Cases |
| `@udibo/oauth2/testing/contract` | `DeviceAuthorizationServiceContractOptions` | `Testing.Contracts.DeviceFixture<TClient, TUser>` |
| `@udibo/oauth2/testing/contract` | `runDeviceAuthorizationServiceContractTests` | Testing.Contracts.DeviceContracts.Cases |
| `@udibo/oauth2/testing/contract` | `MfaStoreContractOptions` | Testing.Contracts.MfaFixture |
| `@udibo/oauth2/testing/contract` | `runMfaStoreContractTests` | Testing.Contracts.MfaContracts.Cases |
| `@udibo/oauth2/testing/contract` | `PasskeyChallengeStoreContractOptions` | `Testing.Contracts.PasskeyFixture<T>` |
| `@udibo/oauth2/testing/contract` | `PasskeyStoreContractOptions` | `Testing.Contracts.PasskeyFixture<T>` |
| `@udibo/oauth2/testing/contract` | `runPasskeyChallengeStoreContractTests` | Testing.Contracts.PasskeyContracts.Challenges |
| `@udibo/oauth2/testing/contract` | `runPasskeyStoreContractTests` | Testing.Contracts.PasskeyContracts.Credentials |
| `@udibo/oauth2/testing/contract` | `runTokenFlowStoreContractTests` | Testing.Contracts.TokenFlowContracts.Cases |
| `@udibo/oauth2/testing/contract` | `TokenFlowStoreContractOptions` | Testing.Contracts.TokenFlowFixture |
| `@udibo/oauth2/testing/contract` | `OtpStoreContractOptions` | Testing.Contracts.OtpFixture |
| `@udibo/oauth2/testing/contract` | `runOtpStoreContractTests` | Testing.Contracts.OtpContracts.Cases |
| `@udibo/oauth2/testing/contract` | `RateLimitStoreContractOptions` | Testing.Contracts.RateLimitFixture |
| `@udibo/oauth2/testing/contract` | `runRateLimitStoreContractTests` | Testing.Contracts.RateLimitContracts.Cases |
| `@udibo/oauth2/testing/contract` | `LockoutStoreContractOptions` | Testing.Contracts.LockoutFixture |
| `@udibo/oauth2/testing/contract` | `runLockoutStoreContractTests` | Testing.Contracts.LockoutContracts.Cases |
| `@udibo/oauth2/testing/contract` | `AuthRequestStorageContractOptions` | Testing.Contracts.AuthRequestFixture |
| `@udibo/oauth2/testing/contract` | `runAuthRequestStorageContractTests` | Testing.Contracts.AuthRequestContracts.Cases |
| `@udibo/oauth2/testing/contract` | `DiscoveryCacheContractOptions` | Testing.Contracts.DiscoveryCacheContracts |
| `@udibo/oauth2/testing/contract` | `runDiscoveryCacheContractTests` | Testing.Contracts.DiscoveryCacheContracts.Cases |
| `@udibo/oauth2/testing/contract` | `runTenantContractTests` | TenantContract.RunAsync (source adapter in tools/tenant) |
| `@udibo/oauth2/testing/contract` | `TenantContractClient` | Testing.FakeTenantClient |
| `@udibo/oauth2/testing/contract` | `TenantContractFixture` | Testing.Contracts.ITenantContractFixture |
| `@udibo/oauth2/testing/contract` | `TenantContractMachineClientOptions` | Testing.Contracts.ITenantContractFixture.AddMachineClientAsync |
| `@udibo/oauth2/testing/contract` | `TenantContractMachinePermission` | Testing.Contracts.ITenantContractFixture.AddMachineClientAsync |
| `@udibo/oauth2/testing/contract` | `TenantContractOptions` | Testing.Contracts.ITenantContractFixture |
| `@udibo/oauth2/testing/contract` | `TenantContractProfile` | Testing.Contracts.ITenantContractFixture.AddUserAsync |
| `@udibo/oauth2/testing/contract` | `TenantContractSignInOptions` | Testing.Contracts.ITenantContractFixture.SignInAsync |
| `@udibo/oauth2/testing/contract` | `TenantContractTokens` | Testing.FakeTenantTokens |
| `@udibo/oauth2/testing/contract` | `IdentityUserContractProfile` | Testing.Contracts.IdentityUserProfile |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractFixture` | `Testing.Contracts.IIdentityUserFixture<TUser>` |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractOptions` | `Testing.Contracts.IIdentityUserFixture<TUser>` |
| `@udibo/oauth2/testing/contract` | `runIdentityUserStoreContractTests` | Testing.Contracts.IdentityUserContracts.Cases |
| `@udibo/oauth2/testing/contract` | `IdentitySessionContractState` | Testing.Contracts.IdentitySessionState |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractFixture` | Testing.Contracts.IIdentitySessionFixture |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractOptions` | Testing.Contracts.IIdentitySessionFixture |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractFixture` | Testing.Contracts.IIdentitySessionFixture |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractOptions` | Testing.Contracts.IIdentitySessionFixture |
| `@udibo/oauth2/testing/contract` | `runListableSessionServiceContractTests` | Testing.Contracts.IdentitySessionContracts.Listing |
| `@udibo/oauth2/testing/contract` | `runRevocableSessionServiceContractTests` | Testing.Contracts.IdentitySessionContracts.Revocation |
| `@udibo/oauth2/crypto` | `timingSafeEqualString` | Secret.Matches |
| `@udibo/oauth2/crypto` | `base64urlEncode` | System.Buffers.Text.Base64Url.EncodeToString() |
| `@udibo/oauth2/crypto` | `base64urlDecode` | System.Buffers.Text.Base64Url.DecodeFromChars() |
| `@udibo/oauth2/crypto` | `randomToken` | Secret.RandomToken |
| `@udibo/oauth2/crypto` | `deriveSealKey` | SealKey.Derive |
| `@udibo/oauth2/crypto` | `seal` | SealKey.Seal |
| `@udibo/oauth2/crypto` | `unseal` | SealKey.Unseal |
| `@udibo/oauth2/crypto` | `sealJson` | SealKey.Seal |
| `@udibo/oauth2/crypto` | `unsealJson` | SealKey.Unseal |
| `@udibo/oauth2/crypto` | `sha256Hash` | Secret.Sha256Hash |
| `@udibo/oauth2/crypto` | `toArrayBuffer` | JavaScript buffer conversion. .NET uses byte arrays and spans directly. |
| `@udibo/oauth2/clock` | `Clock` | System.TimeProvider |
| `@udibo/oauth2/clock` | `systemClock` | System.TimeProvider.System |
| `@udibo/oauth2/clock` | `epochSeconds` | System.DateTimeOffset.ToUnixTimeSeconds() |
| `@udibo/oauth2/url` | `DEFAULT_MAX_RETURN_TO_LENGTH` | RedirectUris.DefaultMaxReturnToLength |
| `@udibo/oauth2/url` | `SafeReturnToOptions` | RedirectUris.SafeReturnTo |
| `@udibo/oauth2/url` | `safeReturnTo` | RedirectUris.SafeReturnTo |
| `@udibo/oauth2/url` | `LoginContinuationOptions` | RedirectUris.LoginContinuation |
| `@udibo/oauth2/url` | `loginContinuation` | RedirectUris.LoginContinuation |

## AuthorizationServer members

| TypeScript | C# |
| --- | --- |
| `resourceServer` | `ResourceServer<TClient, TUser>.AuthenticateAsync` |
| `throwOnError` | `ResourceServer<TClient, TUser>.AuthenticateAsync` |
| `grants` | `AuthorizationServerOptions<TClient, TUser>.{AuthorizationCode, ClientCredentials, RefreshToken, DeviceCode, Password, TokenExchange, ExtraGrants}` |
| `scopesSupported` | `AuthorizationServerOptions<TClient, TUser>.ScopesSupported` |
| `claimsSupported` | `AuthorizationServerOptions<TClient, TUser>.ClaimsSupported` |
| `discoveryCacheControl` | `AuthorizationServer<TClient, TUser>.DiscoveryCacheControl` |
| `signingKeys` | `AuthorizationServices<TClient, TUser>.SigningKeys` |
| `oidcEnabled` | `AuthorizationServices<TClient, TUser>.OidcEnabled` |
| `authorizationContext` | `AuthorizationServer<TClient, TUser>.ResolveServicesAsync` |
| `resolveEndpoints` | `AuthorizationServices<TClient, TUser>.ResolveEndpoints` |
| `bearerToken` | `AuthorizationServer<TClient, TUser>.BearerToken` |
| `createTokenResponse` | `AuthorizationServer<TClient, TUser>.CreateTokenResponseAsync` |
| `handleTokenRequest` | `AuthorizationServer<TClient, TUser>.HandleTokenRequestAsync` |
| `mintIdToken` | `AuthorizationServer<TClient, TUser>.MintIdTokenAsync` |
| `handleOidcMetadataRequest` | `AuthorizationServer<TClient, TUser>.HandleOidcMetadataRequestAsync` |
| `handleJwksRequest` | `AuthorizationServer<TClient, TUser>.HandleJwksRequestAsync` |
| `handleUserInfoRequest` | `AuthorizationServer<TClient, TUser>.HandleUserInfoRequestAsync` |
| `handleEndSessionRequest` | `AuthorizationServer<TClient, TUser>.HandleEndSessionRequestAsync` |
| `authorizeRequestAsGet` | `AuthorizationServer<TClient, TUser>.ConvertAuthorizeFormAsync` |
| `parseAuthorizeParameters` | `AuthorizeParameters.Parse` |
| `handleAuthorizeRequest` | `AuthorizationServer<TClient, TUser>.HandleAuthorizeRequestAsync` |
| `authenticateClient` | `ClientCredentials.AuthenticateAsync` |
| `handleRevocationRequest` | `AuthorizationServer<TClient, TUser>.HandleRevocationRequestAsync` |
| `handleIntrospectionRequest` | `AuthorizationServer<TClient, TUser>.HandleIntrospectionRequestAsync` |
| `getMetadata` | `AuthorizationServer<TClient, TUser>.Metadata` |
| `handleMetadataRequest` | `AuthorizationServer<TClient, TUser>.HandleMetadataRequestAsync` |
| `handleDeviceAuthorizationRequest` | `AuthorizationServer<TClient, TUser>.HandleDeviceAuthorizationRequestAsync` |

## DirectClient members

| TypeScript | C# |
| --- | --- |
| `verifyIdToken` | `DirectClient.VerifyIdTokenAsync` |
| `verifyLogoutToken` | `DirectClient.VerifyLogoutTokenAsync` |
| `subscribe` | `DirectClient.Subscribe` |
| `isConfidential` | `DirectClient.IsConfidential` |
| `usesDpop` | `DirectClient.UsesDpop` |
| `discover` | `DirectClient.DiscoverAsync` |
| `metadata` | `DirectClient.Metadata` |
| `authorizationEndpoint` | `DirectClient.AuthorizationEndpoint` |
| `endSessionEndpoint` | `DirectClient.EndSessionEndpoint` |
| `clientId` | `DirectClient.ClientId` |
| `redirectUri` | `DirectClient.RedirectUri` |
| `login` | `DirectClient.LoginAsync` |
| `handleAuthorizationCallback` | `DirectClient.HandleAuthorizationCallbackAsync` |
| `verifyAuthorizationResponseIssuer` | `DirectClient.VerifyAuthorizationResponseIssuerAsync` |
| `exchangeAuthorizationCode` | `DirectClient.ExchangeAuthorizationCodeAsync` |
| `exchangeRefreshToken` | `DirectClient.ExchangeRefreshTokenAsync` |
| `getClientCredentialsToken` | `DirectClient.GetClientCredentialsTokenAsync` |
| `refresh` | `DirectClient.RefreshAsync` |
| `startDeviceAuthorization` | `DirectClient.StartDeviceAuthorizationAsync` |
| `pollDeviceToken` | `DirectClient.PollDeviceTokenAsync` |
| `introspect` | `DirectClient.IntrospectAsync` |
| `revoke` | `DirectClient.RevokeAsync` |
| `getUserInfo` | `DirectClient.GetUserInfoAsync` |
| `decodeIdToken` | `DirectClient.DecodeUnverifiedIdToken` |
| `fetch` | `DirectClient.SendAsync` |
| `logout` | `DirectClient.LogoutAsync` |
| `getUser` | `DirectClient.GetUserAsync` |
| `getSession` | `DirectClient.GetSessionAsync` |
| `renewSession` | `DirectClient.RenewSessionAsync` |
| `getAccessToken` | `DirectClient.GetAccessTokenAsync` |
| `getAuthorizationHeaders` | `DirectClient.GetAuthorizationHeadersAsync` |

## IdentityService members

| TypeScript | C# |
| --- | --- |
| `signUp` | `Identity.IdentityService<TUser>.SignUpAsync` |
| `signIn` | `Identity.IdentityService<TUser>.SignInAsync` |
| `resetSignInThrottle` | `Identity.IdentityService<TUser>.ResetSignInThrottleAsync` |
| `requestPasswordReset` | `Identity.IdentityService<TUser>.RequestPasswordResetAsync` |
| `resetPassword` | `Identity.IdentityService<TUser>.ResetPasswordAsync` |
| `requestEmailVerification` | `Identity.IdentityService<TUser>.RequestEmailVerificationAsync` |
| `verifyEmail` | `Identity.IdentityService<TUser>.VerifyEmailAsync` |
| `requestAccountUnlock` | `Identity.IdentityService<TUser>.RequestAccountUnlockAsync` |
| `unlockAccount` | `Identity.IdentityService<TUser>.UnlockAccountAsync` |
| `requestSignInLink` | `Identity.IdentityService<TUser>.RequestSignInLinkAsync` |
| `consumeSignInLink` | `Identity.IdentityService<TUser>.ConsumeSignInLinkAsync` |
| `requestSignInCode` | `Identity.IdentityService<TUser>.RequestSignInCodeAsync` |
| `verifySignInCode` | `Identity.IdentityService<TUser>.VerifySignInCodeAsync` |

## MfaService members

| TypeScript | C# |
| --- | --- |
| `startEnrollment` | `Identity.MfaService.StartEnrollmentAsync` |
| `confirmEnrollment` | `Identity.MfaService.ConfirmEnrollmentAsync` |
| `verify` | `Identity.MfaService.VerifyAsync` |
| `isEnrolled` | `Identity.MfaService.IsEnrolledAsync` |
| `enrollmentStatus` | `Identity.MfaService.EnrollmentStatusAsync` |
| `disable` | `Identity.MfaService.DisableAsync` |
| `regenerateRecoveryCodes` | `Identity.MfaService.RegenerateRecoveryCodesAsync` |

## PasskeyService members

| TypeScript | C# |
| --- | --- |
| `maxPasskeysPerUser` | `Identity.PasskeyService.MaxPasskeysPerUser` |
| `startRegistration` | `Identity.PasskeyService.StartRegistrationAsync` |
| `finishRegistration` | `Identity.PasskeyService.FinishRegistrationAsync` |
| `startAuthentication` | `Identity.PasskeyService.StartAuthenticationAsync` |
| `finishAuthentication` | `Identity.PasskeyService.FinishAuthenticationAsync` |
| `listPasskeys` | `Identity.PasskeyService.ListAsync` |
| `renamePasskey` | `Identity.PasskeyService.RenameAsync` |
| `removePasskey` | `Identity.PasskeyService.RemoveAsync` |

## HonoBff members

| TypeScript | C# |
| --- | --- |
| `cookieName` | `Bff.CookieName` |
| `loginStateCookieName` | `Bff.LoginStateCookieName` |
| `csrfHeaderName` | `Bff.CsrfHeaderName` |
| `sessionStore` | `Bff.SessionStore` |
| `clock` | `Bff.Clock` |
| `routes` | `Bff.HandleAsync` |
| `loginContinuation` | `Bff.LoginContinuation` |
| `loginHandler` | `Bff.HandleAsync` |
| `callbackHandler` | `Bff.HandleAsync` |
| `logoutHandler` | `Bff.HandleAsync` |
| `sessionHandler` | `Bff.HandleAsync` |
| `readSession` | `Bff.ReadSessionAsync` |
| `backchannelHandler` | `Bff.HandleAsync` |
| `attachToken` | `Bff.ProtectAsync` |
| `requireScope` | `Bff.ProtectAsync` |
| `protect` | `Bff.ProtectAsync` |
| `proxy` | `Bff.HandleAsync` |

## ResourceServer members

| TypeScript | C# |
| --- | --- |
| `errorFormat` | `ResourceServer<TClient, TUser>.UseProblemDetails` |
| `throwOnError` | `ResourceServer<TClient, TUser>.AuthenticateAsync` |
| `realm` | `ResourceServer<TClient, TUser>.Realm` |
| `clockSkewSeconds` | `ResourceServer<TClient, TUser>.ClockSkew` |
| `buildWwwAuthenticate` | `ResourceServer<TClient, TUser>.BuildWwwAuthenticate` |
| `createErrorResponse` | `ResourceServer<TClient, TUser>.CreateErrorResponse` |
| `handleError` | `ResourceServer<TClient, TUser>.CreateErrorResponse` |
| `handleAuthError` | `ResourceServer<TClient, TUser>.CreateErrorResponse` |
| `getAccessToken` | `ResourceServer<TClient, TUser>.GetAccessTokenAsync` |
| `getToken` | `ResourceServer<TClient, TUser>.GetTokenAsync` |
| `authenticate` | `ResourceServer<TClient, TUser>.AuthenticateAsync` |
| `assertAuthorized` | `ResourceServer<TClient, TUser>.AssertAuthorized` |
| `scopeSatisfies` | `ResourceServer<TClient, TUser>.ScopeSatisfies` |
| `hasScope` | `ResourceServer<TClient, TUser>.HasScope` |
| `assertScope` | `ResourceServer<TClient, TUser>.AssertScope` |

The C# server validates settings at construction. AuthenticateAsync throws on failure.
Call CreateErrorResponse at the HTTP boundary to translate the exception and attach the challenge.
