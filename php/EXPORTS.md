# TypeScript to PHP export map

Regenerate from php/ with `node scripts/export-map.ts`. Names are relative to Udibo\OAuth2.

| Import | TypeScript | PHP |
| --- | --- | --- |
| `@udibo/oauth2/server` | `AccessTokenFormat` | `AccessTokenFormat` |
| `@udibo/oauth2/server` | `ClientCredentials` | `BasicAuth` |
| `@udibo/oauth2/server` | `Client` | `ClientInterface` |
| `@udibo/oauth2/server` | `AuthorizeAuthenticationRequest` | `Server\AuthenticationRequest` |
| `@udibo/oauth2/server` | `AuthenticationContext` | `AuthenticationContext` |
| `@udibo/oauth2/server` | `AuthenticationRequest` | `Server\AuthenticationRequest` |
| `@udibo/oauth2/server` | `ActorClaim` | `ActorClaim` |
| `@udibo/oauth2/server` | `IntrospectionResponse` | Protocol JSON objects use stdClass to preserve object keys and empty objects. |
| `@udibo/oauth2/server` | `RefreshToken` | `RefreshToken` |
| `@udibo/oauth2/server` | `Token` | `Token` |
| `@udibo/oauth2/server` | `TokenConfirmation` | `TokenConfirmation` |
| `@udibo/oauth2/server` | `TokenResponse` | Protocol JSON objects use stdClass to preserve object keys and empty objects. |
| `@udibo/oauth2/server` | `User` | `UserInterface` |
| `@udibo/oauth2/server` | `OAuth2Types` | PHPStan templates parameterize the client and user on each service. |
| `@udibo/oauth2/server` | `Scope` | `Scope` |
| `@udibo/oauth2/server` | `ScopeSyntaxError` | InvalidArgumentException from Scope::__construct |
| `@udibo/oauth2/server` | `isSecretPlaceholder` | Compare the string strictly with Secret::PLACEHOLDER. |
| `@udibo/oauth2/server` | `Secret` | `Secret` |
| `@udibo/oauth2/server` | `SECRET_PLACEHOLDER` | `Secret::PLACEHOLDER` |
| `@udibo/oauth2/server` | `SecretInput` | Use Secret for a credential and a sensitive string at a wire boundary (rule 14). |
| `@udibo/oauth2/server` | `Authorization` | `Authorization` |
| `@udibo/oauth2/server` | `authorizationFromClaims` | `Authorization::fromClaims` |
| `@udibo/oauth2/server` | `AuthorizationFailure` | `AuthorizationFailure` |
| `@udibo/oauth2/server` | `AuthorizationInit` | `Authorization::__construct` |
| `@udibo/oauth2/server` | `OrganizationContext` | `OrganizationContext` |
| `@udibo/oauth2/server` | `OrganizationMatch` | `OrganizationRequirement::byId or OrganizationRequirement::bySlug` |
| `@udibo/oauth2/server` | `OrganizationRequirement` | `OrganizationRequirement` |
| `@udibo/oauth2/server` | `RequireConditions` | `RequireConditions` |
| `@udibo/oauth2/server` | `AccessDeniedError` | `ErrorCode::AccessDenied` |
| `@udibo/oauth2/server` | `AccountSelectionRequiredError` | `ErrorCode::AccountSelectionRequired` |
| `@udibo/oauth2/server` | `AuthorizationPendingError` | `ErrorCode::AuthorizationPending` |
| `@udibo/oauth2/server` | `ConsentRequiredError` | `ErrorCode::ConsentRequired` |
| `@udibo/oauth2/server` | `ExpiredTokenError` | `ErrorCode::ExpiredToken` |
| `@udibo/oauth2/server` | `InsufficientPermissionsError` | `ErrorCode::InsufficientPermissions` |
| `@udibo/oauth2/server` | `InsufficientScopeError` | `ErrorCode::InsufficientScope` |
| `@udibo/oauth2/server` | `InteractionRequiredError` | `ErrorCode::InteractionRequired` |
| `@udibo/oauth2/server` | `InvalidClientError` | `ErrorCode::InvalidClient` |
| `@udibo/oauth2/server` | `InvalidDpopProofError` | `ErrorCode::InvalidDpopProof` |
| `@udibo/oauth2/server` | `InvalidGrantError` | `ErrorCode::InvalidGrant` |
| `@udibo/oauth2/server` | `InvalidRequestError` | `ErrorCode::InvalidRequest` |
| `@udibo/oauth2/server` | `InvalidScopeError` | `ErrorCode::InvalidScope` |
| `@udibo/oauth2/server` | `InvalidTokenError` | `ErrorCode::InvalidToken` |
| `@udibo/oauth2/server` | `InvalidTargetError` | `ErrorCode::InvalidTarget` |
| `@udibo/oauth2/server` | `isLocalOAuth2Error` | Check instanceof OAuth2Error and inspect the upstream property (rule 8). |
| `@udibo/oauth2/server` | `isOAuth2Error` | Use instanceof OAuth2Error at the handler boundary (rule 8). |
| `@udibo/oauth2/server` | `isUpstreamOAuth2Error` | Check instanceof OAuth2Error and inspect the upstream property (rule 8). |
| `@udibo/oauth2/server` | `LoginRequiredError` | `ErrorCode::LoginRequired` |
| `@udibo/oauth2/server` | `OAuth2Error` | `OAuth2Error` |
| `@udibo/oauth2/server` | `RequestNotSupportedError` | `ErrorCode::RequestNotSupported` |
| `@udibo/oauth2/server` | `RequestUriNotSupportedError` | `ErrorCode::RequestUriNotSupported` |
| `@udibo/oauth2/server` | `ServerError` | `ErrorCode::ServerError` |
| `@udibo/oauth2/server` | `SlowDownError` | `ErrorCode::SlowDown` |
| `@udibo/oauth2/server` | `TemporarilyUnavailableError` | `ErrorCode::TemporarilyUnavailable` |
| `@udibo/oauth2/server` | `toOAuth2Error` | `OAuth2Error::atBoundary` |
| `@udibo/oauth2/server` | `UnauthorizedClientError` | `ErrorCode::UnauthorizedClient` |
| `@udibo/oauth2/server` | `UnsupportedGrantTypeError` | `ErrorCode::UnsupportedGrantType` |
| `@udibo/oauth2/server` | `UnsupportedResponseTypeError` | `ErrorCode::UnsupportedResponseType` |
| `@udibo/oauth2/server` | `UnsupportedTokenTypeError` | `ErrorCode::UnsupportedTokenType` |
| `@udibo/oauth2/server` | `UseDpopNonceError` | `ErrorCode::UseDpopNonce` |
| `@udibo/oauth2/server` | `OAuth2ErrorClass` | Use OAuth2Error::class with the ErrorCode enum. |
| `@udibo/oauth2/server` | `OAuth2ErrorOptions` | `OAuth2Error::__construct` |
| `@udibo/oauth2/server` | `OAuth2ProblemDetailsExtensions` | OAuth2Error::extensions() returns a stdClass. |
| `@udibo/oauth2/server` | `AuthenticationOutcome` | `Server\AuthenticationOutcome` |
| `@udibo/oauth2/server` | `satisfiesAuthenticationRequest` | `Server\AuthenticationRequest::satisfiedBy` |
| `@udibo/oauth2/server` | `TokenReader` | `Store\TokenReaderInterface` |
| `@udibo/oauth2/server` | `DPOP_SIGNING_ALGORITHMS` | Client\DpopProof and Resource\DpopVerifier use ES256. |
| `@udibo/oauth2/server` | `MemoryDpopReplayStore` | `Store\MemoryDpopReplayStore` |
| `@udibo/oauth2/server` | `verifyDpopProof` | `Resource\DpopVerifier::verify` |
| `@udibo/oauth2/server` | `DpopNonceOptions` | `Server\DpopNonceInterface` |
| `@udibo/oauth2/server` | `DpopOptions` | `Resource\DpopVerifier::__construct` |
| `@udibo/oauth2/server` | `DpopProof` | `Resource\DpopVerifier::verify` |
| `@udibo/oauth2/server` | `DpopProofTarget` | `Resource\DpopVerifier::verify` |
| `@udibo/oauth2/server` | `DpopReplayStore` | `Store\DpopReplayStoreInterface` |
| `@udibo/oauth2/server` | `checkRedirectUriPattern` | `RedirectUri::checkPattern` |
| `@udibo/oauth2/server` | `isRedirectUriPattern` | `RedirectUri::isPattern` |
| `@udibo/oauth2/server` | `matchRedirectUri` | `RedirectUri::match` |
| `@udibo/oauth2/server` | `IsPublicSuffix` | Pass a callable(string): bool to RedirectUri::match. |
| `@udibo/oauth2/server` | `RedirectUriPatternRule` | `RedirectUriPatternRule` |
| `@udibo/oauth2/server` | `RedirectUriPatternViolation` | `RedirectUriPatternViolation` |
| `@udibo/oauth2/server/authorization` | `EndSessionContext` | `Server\ServerServices::endSession` |
| `@udibo/oauth2/server/authorization` | `EndSessionResult` | `Server\ServerServices::endSession` |
| `@udibo/oauth2/server/authorization` | `EndSessionFn` | `Server\ServerServices::endSession` |
| `@udibo/oauth2/server/authorization` | `UncheckedServices` | ServerServices and the grant constructors require typed service dependencies. |
| `@udibo/oauth2/server/authorization` | `ServedBy` | ServerServices and the grant constructors require typed service dependencies. |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerGrants` | `Server\ServerServices::grants` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerServices` | `Server\ServerServices` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerContext` | `Server\ServerServices` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerOptions` | `Server\AuthorizationServer::__construct` |
| `@udibo/oauth2/server/authorization` | `RotatedOutRevocationEvent` | `Server\RefreshTokenGrant::onRotatedOutRevocation` |
| `@udibo/oauth2/server/authorization` | `AuthorizeAuthenticationRequest` | `Server\AuthenticationRequest` |
| `@udibo/oauth2/server/authorization` | `AuthenticateUserFn` | `Server\AuthorizationCodeGrant::user` |
| `@udibo/oauth2/server/authorization` | `HandleConsentFn` | `Server\AuthorizationCodeGrant::approve` |
| `@udibo/oauth2/server/authorization` | `ResolvedEndpoints` | `Server\ServerServices::endpoints` |
| `@udibo/oauth2/server/authorization` | `EndpointKey` | `Server\Endpoint` |
| `@udibo/oauth2/server/authorization` | `BUILT_IN_GRANT_TYPES` | `GrantType` |
| `@udibo/oauth2/server/authorization` | `isGrantType` | `GrantType::parse` |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_PATHS` | `Server\Endpoint` |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_METHODS` | `Server\Endpoint::methods` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerConstructor` | `Server\AuthorizationServer::__construct` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServer` | `Server\AuthorizationServer` |
| `@udibo/oauth2/server/authorization` | `localAuthServerFetch` | `Testing\InProcessIssuer` |
| `@udibo/oauth2/server/authorization` | `AuthenticatedClient` | `Server\AuthenticatedClient` |
| `@udibo/oauth2/server/authorization` | `authenticateRequestClient` | `Server\AuthenticatedClient::fromRequest` |
| `@udibo/oauth2/server/authorization` | `ClientAuthenticationMethod` | `Client\ClientAuthentication` |
| `@udibo/oauth2/server/authorization` | `acceptScope` | `TokenPolicyInterface::acceptedScope` |
| `@udibo/oauth2/server/authorization` | `bindingExtensions` | `AccessTokenExtensions::fromBinding` |
| `@udibo/oauth2/server/authorization` | `capAtFamilyExpiry` | `Server\RefreshTokenGrant::capAtFamilyExpiry` |
| `@udibo/oauth2/server/authorization` | `generateToken` | `TokenGeneratorInterface` |
| `@udibo/oauth2/server/authorization` | `GenerateTokenRequest` | `AccessTokenRequest or RefreshTokenRequest` |
| `@udibo/oauth2/server/authorization` | `Grant` | `Server\ExtensionGrantInterface` |
| `@udibo/oauth2/server/authorization` | `GrantOptions` | `Server\GrantSettings::__construct or Server\ServerServices::clock or Server\RefreshTokenGrant::issueFor` |
| `@udibo/oauth2/server/authorization` | `GrantServiceRequirements` | Typed store and service interfaces express the required methods. |
| `@udibo/oauth2/server/authorization` | `grantServiceRequirements` | ServerServices validates the atomic store interfaces at construction. PHP needs no runtime method table. |
| `@udibo/oauth2/server/authorization` | `GrantServices` | `Server\ServerServices` |
| `@udibo/oauth2/server/authorization` | `GrantSettings` | `Server\GrantSettings` |
| `@udibo/oauth2/server/authorization` | `grantSettings` | `Server\ServerServices::grantSettings` |
| `@udibo/oauth2/server/authorization` | `parseScope` | `Scope::__construct` |
| `@udibo/oauth2/server/authorization` | `saveIssuedToken` | `Store\TokenStoreInterface::save` |
| `@udibo/oauth2/server/authorization` | `TokenRequest` | The PSR-15 server handles the request and prepares the response before commit. ExtensionGrantInterface::authorize receives the authenticated client, ordered form pairs without client_secret and the scope. |
| `@udibo/oauth2/server/authorization` | `TokenRequestBinding` | `TokenConfirmation` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrant` | `Server\AuthorizationCodeGrant` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantOptions` | `Server\AuthorizationCodeGrant::__construct` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantServices` | `Server\AuthorizationCodeGrant` |
| `@udibo/oauth2/server/authorization` | `CodeReuseEvent` | `Server\CodeReuseEvent` |
| `@udibo/oauth2/server/authorization` | `GenerateAuthorizationCodeOptions` | `Server\ServerServices::generateAuthorizationCode` |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrant` | `Server\ServerServices::clientCredentials` |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantOptions` | `Server\ServerServices::clientCredentials` |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantServices` | `Server\ServerServices::clients or Server\ServerServices::tokens` |
| `@udibo/oauth2/server/authorization` | `checkClientTokenSizes` | `Server\ClientTokenSizes::check` |
| `@udibo/oauth2/server/authorization` | `CheckClientTokenSizesOptions` | `Server\ClientTokenSizes::check` |
| `@udibo/oauth2/server/authorization` | `ClientTokenSizes` | `Server\ClientTokenSizes` |
| `@udibo/oauth2/server/authorization` | `jwtTokenGenerator` | `Server\JwtTokenGenerator` |
| `@udibo/oauth2/server/authorization` | `JwtTokenGeneratorOptions` | `Server\JwtTokenGenerator::__construct` |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | `Server\ClientTokenSizes::DEFAULT_MAX_ACCESS_TOKEN_BYTES` |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ID_TOKEN_BYTES` | `Server\ClientTokenSizes::DEFAULT_MAX_ID_TOKEN_BYTES` |
| `@udibo/oauth2/server/authorization` | `exportSigningKeyJwk` | `Crypto\SigningKey::export` |
| `@udibo/oauth2/server/authorization` | `GenerateSigningKeyOptions` | `SigningAlgorithm` |
| `@udibo/oauth2/server/authorization` | `generateSigningKey` | `Crypto\SigningKey::generate` |
| `@udibo/oauth2/server/authorization` | `importSigningKeyJwk` | `Crypto\SigningKey::__construct` |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProvider` | `Server\SigningKeys` |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProviderOptions` | `Server\SigningKeys::__construct` |
| `@udibo/oauth2/server/authorization` | `SIGNING_ALGORITHMS` | `SigningAlgorithm` |
| `@udibo/oauth2/server/authorization` | `SigningAlgorithm` | `SigningAlgorithm` |
| `@udibo/oauth2/server/authorization` | `SigningKey` | `Crypto\SigningKey` |
| `@udibo/oauth2/server/authorization` | `SigningKeyProvider` | `Server\SigningKeys` |
| `@udibo/oauth2/server/authorization` | `signJwt` | `Crypto\SigningKey::sign` |
| `@udibo/oauth2/server/authorization` | `StaticSigningKeyProvider` | `Server\SigningKeys` |
| `@udibo/oauth2/server/authorization` | `JwtAccessTokenClient` | `ClientRegistration` |
| `@udibo/oauth2/server/authorization` | `TokenSize` | `Server\TokenSize` |
| `@udibo/oauth2/server/authorization` | `verifyJwt` | `Crypto\VerificationKey::verify` |
| `@udibo/oauth2/server/authorization` | `VerifyJwtOptions` | `Crypto\VerificationKey::verify` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrant` | `Server\RefreshTokenGrant` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantOptions` | `Server\RefreshTokenGrant::__construct` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantServices` | `Server\RefreshTokenGrant or Store\TokenStoreInterface` |
| `@udibo/oauth2/server/authorization` | `TokenReuseEvent` | `Server\RefreshTokenGrant::onReuse` |
| `@udibo/oauth2/server/authorization` | `PasswordGrant` | `Server\ServerServices::legacyPassword` |
| `@udibo/oauth2/server/authorization` | `PasswordGrantOptions` | `Server\ServerServices::legacyPassword` |
| `@udibo/oauth2/server/authorization` | `PasswordGrantServices` | `Server\ServerServices::legacyPassword` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrant` | `Server\ServerServices::devices` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantOptions` | `Server\ServerServices::devices or Server\ServerServices::verificationUri` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantServices` | `Server\ServerServices::devices or Server\ServerServices::verificationUri` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrant` | `Server\TokenExchangeGrant` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeContext` | `Server\TokenExchangeGrant::mayAct` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeEvent` | `Server\TokenExchangeGrant::onExchange` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantOptions` | `Server\TokenExchangeGrant::__construct` |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantServices` | `Server\TokenExchangeGrant` |
| `@udibo/oauth2/server/authorization` | `AccessTokenExtensions` | `AccessTokenExtensions` |
| `@udibo/oauth2/server/authorization` | `AccessTokenRequest` | `AccessTokenRequest` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeTokenStore` | `Store\AuthorizationCodeTokenStoreInterface` |
| `@udibo/oauth2/server/authorization` | `CodeExchange` | `Store\Exchanged or Store\Claimed or Store\Refused` |
| `@udibo/oauth2/server/authorization` | `defaultTokenPolicy` | `DefaultTokenPolicy` |
| `@udibo/oauth2/server/authorization` | `DefaultTokenPolicyOptions` | `DefaultTokenPolicy::__construct` |
| `@udibo/oauth2/server/authorization` | `DeviceCodeTokenStore` | `Store\DeviceCodeTokenStoreInterface` |
| `@udibo/oauth2/server/authorization` | `opaqueTokenGenerator` | `OpaqueTokenGenerator` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenRequest` | `RefreshTokenRequest` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenStore` | `Store\RefreshTokenStoreInterface` |
| `@udibo/oauth2/server/authorization` | `ResourcePolicy` | `Server\ResourcePolicyInterface` |
| `@udibo/oauth2/server/authorization` | `ResourcePolicyContext` | `GrantType` |
| `@udibo/oauth2/server/authorization` | `ScopeDecision` | `ScopeDecision` |
| `@udibo/oauth2/server/authorization` | `TokenGenerator` | `TokenGeneratorInterface` |
| `@udibo/oauth2/server/authorization` | `TokenPolicy` | `TokenPolicyInterface` |
| `@udibo/oauth2/server/authorization` | `TokenStore` | `Store\TokenStoreInterface` |
| `@udibo/oauth2/server/authorization` | `TokenTypeHint` | `TokenTypeHint` |
| `@udibo/oauth2/server/authorization` | `ClientService` | `Store\ClientServiceInterface` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaults` | `Store\AuthorizationCodeServiceDefaults` |
| `@udibo/oauth2/server/authorization` | `authorizationCodeServiceDefaults` | `Store\AuthorizationCodeServiceDefaults::__construct` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaultsOptions` | `Store\AuthorizationCodeServiceDefaults::__construct` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeService` | `Store\AuthorizationCodeServiceInterface` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationKey` | `DeviceAuthorizationKey` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationService` | `Store\DeviceAuthorizationServiceInterface` |
| `@udibo/oauth2/server/authorization` | `deviceAuthorizationKey` | `DeviceAuthorization::key` |
| `@udibo/oauth2/server/authorization` | `UserService` | `Store\UserServiceInterface` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCode` | `AuthorizationCode` |
| `@udibo/oauth2/server/authorization` | `AuthorizeParameters` | `Server\AuthenticationRequest` |
| `@udibo/oauth2/server/authorization` | `AuthenticationRequest` | `Server\AuthenticationRequest` |
| `@udibo/oauth2/server/authorization` | `AuthenticationOutcome` | `Server\AuthenticationOutcome` |
| `@udibo/oauth2/server/authorization` | `satisfiesAuthenticationRequest` | `Server\AuthenticationRequest::satisfiedBy` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorization` | `DeviceAuthorization` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerMetadata` | Protocol JSON objects use stdClass to preserve object keys and empty objects. |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationResponse` | `Client\DevicePrompt` |
| `@udibo/oauth2/server/authorization` | `ErrorResponse` | `OAuth2Error` |
| `@udibo/oauth2/server/authorization` | `OAuth2ErrorCode` | `ErrorCode` |
| `@udibo/oauth2/server/authorization` | `challengeMethods` | `Pkce::method` |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MAX_LENGTH` | `Pkce::MAX_LENGTH` |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MIN_LENGTH` | `Pkce::MIN_LENGTH` |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_PATTERN` | `Pkce::PATTERN` |
| `@udibo/oauth2/server/authorization` | `generateCodeChallenge` | `Pkce::challenge` |
| `@udibo/oauth2/server/authorization` | `generateCodeVerifier` | `Pkce::generateVerifier` |
| `@udibo/oauth2/server/authorization` | `generateState` | `Pkce::generateState` |
| `@udibo/oauth2/server/authorization` | `getChallengeMethod` | `Pkce::method` |
| `@udibo/oauth2/server/authorization` | `validateCodeChallenge` | `Pkce::validChallenge` |
| `@udibo/oauth2/server/authorization` | `validateCodeVerifier` | `Pkce::valid` |
| `@udibo/oauth2/server/authorization` | `verifyCodeChallenge` | `Pkce::verify` |
| `@udibo/oauth2/server/authorization` | `ChallengeMethod` | `Pkce::method` |
| `@udibo/oauth2/server/authorization` | `ChallengeMethods` | `Pkce::method` |
| `@udibo/oauth2/server/authorization` | `encodeBasicAuth` | `BasicAuth::encode` |
| `@udibo/oauth2/server/authorization` | `parseBasicAuth` | `BasicAuth::parse` |
| `@udibo/oauth2/server/authorization` | `tryParseBasicAuth` | `BasicAuth::parse` |
| `@udibo/oauth2/server/authorization` | `BasicAuth` | `BasicAuth` |
| `@udibo/oauth2/server/authorization` | `checkRedirectUriPattern` | `RedirectUri::checkPattern` |
| `@udibo/oauth2/server/authorization` | `isRedirectUriPattern` | `RedirectUri::isPattern` |
| `@udibo/oauth2/server/authorization` | `matchRedirectUri` | `RedirectUri::match` |
| `@udibo/oauth2/server/authorization` | `IsPublicSuffix` | Pass a callable(string): bool to RedirectUri::match. |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternRule` | `RedirectUriPatternRule` |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternViolation` | `RedirectUriPatternViolation` |
| `@udibo/oauth2/server/resource` | `BEARER_TOKEN` | Use the Bearer and DPoP scheme strings on PSR-7 requests. |
| `@udibo/oauth2/server/resource` | `DPOP_TOKEN` | Use the Bearer and DPoP scheme strings on PSR-7 requests. |
| `@udibo/oauth2/server/resource` | `ResourceServerServices` | `Resource\ResourceContext` |
| `@udibo/oauth2/server/resource` | `ResourceServerContext` | `Resource\ResourceContext` |
| `@udibo/oauth2/server/resource` | `ResourceServerOptions` | `Resource\ResourceServer::__construct` |
| `@udibo/oauth2/server/resource` | `AuthenticatedContext` | `Resource\AuthenticatedContext` |
| `@udibo/oauth2/server/resource` | `ResourceServerConstructor` | `Resource\ResourceServer::__construct` |
| `@udibo/oauth2/server/resource` | `ResourceServer` | `Resource\ResourceServer` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReader` | `Resource\CombinedTokenReader` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReaderOptions` | `Resource\CombinedTokenReader::__construct` |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReader` | `Resource\IntrospectionTokenReader` |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReaderOptions` | `Resource\IntrospectionTokenReader::__construct` |
| `@udibo/oauth2/server/resource` | `JwksTokenReader` | `Resource\JwksTokenReader` |
| `@udibo/oauth2/server/resource` | `JwksTokenReaderOptions` | `Resource\JwksTokenReader::__construct` |
| `@udibo/oauth2/server/resource` | `JwtAccessTokenClaims` | `Resource\TokenProjection` |
| `@udibo/oauth2/server/public-suffix` | `isPublicSuffix` | `PublicSuffixList::__invoke` |
| `@udibo/oauth2/server/public-suffix` | `publicSuffixListInfo` | `PublicSuffixList` |
| `@udibo/oauth2/client` | `BaseLoginOptions` | `Client\DirectClient::login` |
| `@udibo/oauth2/client` | `BaseOptions` | `Client\ClientHttp::__construct` |
| `@udibo/oauth2/client` | `LoginRedirect` | `Client\LoginRedirect` |
| `@udibo/oauth2/client` | `LogoutOptions` | `Client\DirectClient::logout` |
| `@udibo/oauth2/client` | `LogoutRedirect` | `Client\LogoutRedirect` |
| `@udibo/oauth2/client` | `OAuth2Client` | `Client\DirectClient` |
| `@udibo/oauth2/client` | `SessionState` | `Client\SessionState` |
| `@udibo/oauth2/client` | `SIGNED_OUT` | `Client\SessionState::signedOut` |
| `@udibo/oauth2/client` | `UserInfoClaims` | Protocol JSON objects use stdClass to preserve object keys and empty objects. |
| `@udibo/oauth2/client` | `BffClient` | The JavaScript browser client calls the PSR-15 Bff handler. |
| `@udibo/oauth2/client` | `BffClientOptions` | The JavaScript browser client calls the PSR-15 Bff handler. |
| `@udibo/oauth2/client` | `BffEndpoints` | The JavaScript browser client calls the PSR-15 Bff handler. |
| `@udibo/oauth2/client` | `AuthorizationCallbackResult` | `Client\ExchangeResult` |
| `@udibo/oauth2/client` | `AuthorizationRedirect` | `Client\LoginRedirect` |
| `@udibo/oauth2/client` | `AuthorizedRequest` | `Client\DirectClient::request` |
| `@udibo/oauth2/client` | `AuthorizationServerEndpoints` | `Client\DirectClient::__construct` |
| `@udibo/oauth2/client` | `DeviceAuthorizationOptions` | `Client\DirectClient::authorizeDevice` |
| `@udibo/oauth2/client` | `DirectClient` | `Client\DirectClient` |
| `@udibo/oauth2/client` | `DirectClientOptions` | `Client\DirectClient::__construct` |
| `@udibo/oauth2/client` | `ExchangeOptions` | `Client\DirectClient::exchangeAuthorizationCode` |
| `@udibo/oauth2/client` | `RefreshExchangeOptions` | `Client\DirectClient::exchangeRefreshToken` |
| `@udibo/oauth2/client` | `ExchangeResult` | `Client\ExchangeResult` |
| `@udibo/oauth2/client` | `IntrospectionResult` | `Client\DirectClient::introspect` |
| `@udibo/oauth2/client` | `LoginOptions` | `Client\DirectClient::login` |
| `@udibo/oauth2/client` | `LogoutTokenSubject` | `Client\LogoutTokenSubject` |
| `@udibo/oauth2/client` | `PollDeviceTokenOptions` | `Client\DirectClient::pollDeviceToken` |
| `@udibo/oauth2/client` | `PrivateNetworkRefusedError` | Client network policy is supplied through Client\NetworkGuardInterface. |
| `@udibo/oauth2/client` | `VerifyIssuerOptions` | `Client\DirectClient::verifyAuthorizationResponseIssuer` |
| `@udibo/oauth2/client` | `createDpopProof` | `Client\DpopProof::sign` |
| `@udibo/oauth2/client` | `DpopKey` | Client\DpopProof accepts an OpenSSLAsymmetricKey. |
| `@udibo/oauth2/client` | `DpopProofClaims` | `Client\DpopProof::sign` |
| `@udibo/oauth2/client` | `generateDpopKey` | `Client\DpopProof::generateKey` |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | `Client\MemoryDiscoveryCache::DEFAULT_MAX_ENTRIES` |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_TTL_MS` | `Client\MemoryDiscoveryCache::DEFAULT_TTL_MS` |
| `@udibo/oauth2/client` | `DiscoveryCache` | `Client\DiscoveryCacheInterface` |
| `@udibo/oauth2/client` | `DiscoveryCacheEntry` | `Client\DiscoveryCacheEntry` |
| `@udibo/oauth2/client` | `MemoryDiscoveryCache` | `Client\MemoryDiscoveryCache` |
| `@udibo/oauth2/client` | `MemoryDiscoveryCacheOptions` | `Client\MemoryDiscoveryCache::__construct` |
| `@udibo/oauth2/client` | `AuthenticatedEvent` | `Client\SessionEvent::Authenticated` |
| `@udibo/oauth2/client` | `ErrorEvent` | `Client\SessionEvent::Error` |
| `@udibo/oauth2/client` | `LoggedOutEvent` | `Client\SessionEvent::LoggedOut` |
| `@udibo/oauth2/client` | `OAuth2ClientEvent` | `Client\SessionEvent` |
| `@udibo/oauth2/client` | `OAuth2ClientEventListener` | `Client\DirectClient::__construct` |
| `@udibo/oauth2/client` | `TokenRefreshedEvent` | `Client\SessionEvent::TokenRefreshed` |
| `@udibo/oauth2/client` | `AuthRequestRecord` | `AuthRequestRecord` |
| `@udibo/oauth2/client` | `AuthRequestStorage` | `Store\AuthRequestStorageInterface` |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorage` | `Store\MemoryAuthRequestStorage` |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorageOptions` | `Store\MemoryAuthRequestStorage::__construct` |
| `@udibo/oauth2/client` | `MemoryRefreshTokenStorage` | `Client\MemoryRefreshTokenStorage` |
| `@udibo/oauth2/client` | `MemoryTokenStorage` | `Client\MemoryTokenStorage` |
| `@udibo/oauth2/client` | `RefreshTokenStorage` | `Client\RefreshTokenStorageInterface` |
| `@udibo/oauth2/client` | `restoreAuthRequestRecord` | `Store\StoredAuthRequestRecord::restore` |
| `@udibo/oauth2/client` | `restoreTokenBundle` | `Client\StoredTokenBundle::restore` |
| `@udibo/oauth2/client` | `StoredAuthRequestRecord` | `Store\StoredAuthRequestRecord` |
| `@udibo/oauth2/client` | `storedAuthRequestRecord` | `Store\StoredAuthRequestRecord::fromRecord` |
| `@udibo/oauth2/client` | `StoredTokenBundle` | `Client\StoredTokenBundle` |
| `@udibo/oauth2/client` | `storedTokenBundle` | `Client\StoredTokenBundle::fromBundle` |
| `@udibo/oauth2/client` | `TokenBundle` | `Client\TokenBundle` |
| `@udibo/oauth2/client` | `TokenStorage` | `Client\TokenStorageInterface` |
| `@udibo/oauth2/client` | `isSecretPlaceholder` | Compare the string strictly with Secret::PLACEHOLDER. |
| `@udibo/oauth2/client` | `Secret` | `Secret` |
| `@udibo/oauth2/client` | `SECRET_PLACEHOLDER` | `Secret::PLACEHOLDER` |
| `@udibo/oauth2/client` | `SecretInput` | Use Secret for a credential and a sensitive string at a wire boundary (rule 14). |
| `@udibo/oauth2/client` | `checkPermissions` | `Client\PermissionClient::checkPermissions` |
| `@udibo/oauth2/client` | `CheckPermissionsOptions` | `Client\PermissionClient::checkPermissions` |
| `@udibo/oauth2/client` | `CheckPermissionsResult` | `Client\CheckPermissionsResult` |
| `@udibo/oauth2/client` | `CheckResource` | `Client\CheckResource` |
| `@udibo/oauth2/client` | `Authorization` | `Authorization` |
| `@udibo/oauth2/client` | `authorizationFromClaims` | `Authorization::fromClaims` |
| `@udibo/oauth2/client` | `OrganizationContext` | `OrganizationContext` |
| `@udibo/oauth2/client` | `OrganizationMatch` | `OrganizationRequirement::byId or OrganizationRequirement::bySlug` |
| `@udibo/oauth2/client` | `OrganizationRequirement` | `OrganizationRequirement` |
| `@udibo/oauth2/client` | `isLocalOAuth2Error` | Check instanceof OAuth2Error and inspect the upstream property (rule 8). |
| `@udibo/oauth2/client` | `isOAuth2Error` | Use instanceof OAuth2Error at the handler boundary (rule 8). |
| `@udibo/oauth2/client` | `isUpstreamOAuth2Error` | Check instanceof OAuth2Error and inspect the upstream property (rule 8). |
| `@udibo/oauth2/client` | `OAuth2Error` | `OAuth2Error` |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorage` | Browser storage belongs to the TypeScript client. |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorageOptions` | Browser storage belongs to the TypeScript client. |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorage` | Browser storage belongs to the TypeScript client. |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorageOptions` | Browser storage belongs to the TypeScript client. |
| `@udibo/oauth2/identity` | `DEFAULT_PBKDF2_ITERATIONS` | `Identity\Pbkdf2PasswordHasher::__construct` |
| `@udibo/oauth2/identity` | `generateSalt` | `Identity\Pbkdf2PasswordHasher::generateSalt` |
| `@udibo/oauth2/identity` | `hashPassword` | `Crypto\Password::hash` |
| `@udibo/oauth2/identity` | `LEGACY_PBKDF2_ITERATIONS` | Identity\Pbkdf2PasswordHasher recognizes historical records with 100000 iterations. |
| `@udibo/oauth2/identity` | `PasswordCredential` | `Identity\PasswordCredential` |
| `@udibo/oauth2/identity` | `PasswordHasher` | `Identity\PasswordHasherInterface` |
| `@udibo/oauth2/identity` | `PasswordHashParams` | `Identity\PasswordHashParams` |
| `@udibo/oauth2/identity` | `PasswordIdentityService` | `Identity\Pbkdf2PasswordHasher` |
| `@udibo/oauth2/identity` | `PasswordIdentityServiceOptions` | `Identity\Pbkdf2PasswordHasher::__construct` |
| `@udibo/oauth2/identity` | `PBKDF2_SHA256` | `Identity\Pbkdf2PasswordHasher::hash` |
| `@udibo/oauth2/identity` | `verifyPassword` | `Crypto\Password::verify` |
| `@udibo/oauth2/identity` | `classifyIdentifier` | `Text::identifier` |
| `@udibo/oauth2/identity` | `createIdentifierResolver` | `Identity\IdentifierResolver` |
| `@udibo/oauth2/identity` | `IdentifierKind` | `Text::identifier` |
| `@udibo/oauth2/identity` | `IdentifierLookups` | `Identity\IdentifierResolver::__construct` |
| `@udibo/oauth2/identity` | `CreatedToken` | `Identity\CreatedToken` |
| `@udibo/oauth2/identity` | `CreateTokenOptions` | `Identity\TokenFlowService::create` |
| `@udibo/oauth2/identity` | `MemoryTokenFlowStore` | `Store\MemoryTokenFlowStore` |
| `@udibo/oauth2/identity` | `ResolvedToken` | `Identity\ResolvedToken` |
| `@udibo/oauth2/identity` | `TokenFlowRecord` | `Store\TokenFlowRecord` |
| `@udibo/oauth2/identity` | `TokenFlowService` | `Identity\TokenFlowService` |
| `@udibo/oauth2/identity` | `TokenFlowServiceOptions` | `Identity\TokenFlowService::__construct` |
| `@udibo/oauth2/identity` | `TokenFlowStore` | `Store\TokenFlowStoreInterface` |
| `@udibo/oauth2/identity` | `TokenPurpose` | `Identity\TokenPurpose` |
| `@udibo/oauth2/identity` | `TokenStatus` | `Identity\ResolvedToken or Identity\TokenRefusal` |
| `@udibo/oauth2/identity` | `buildResetUrl` | `Identity\DeliveryUrl::forPurpose` |
| `@udibo/oauth2/identity` | `buildSignInUrl` | `Identity\DeliveryUrl::forPurpose` |
| `@udibo/oauth2/identity` | `buildTokenUrl` | `Identity\DeliveryUrl::buildTokenUrl` |
| `@udibo/oauth2/identity` | `buildUnlockUrl` | `Identity\DeliveryUrl::forPurpose` |
| `@udibo/oauth2/identity` | `buildVerificationUrl` | `Identity\DeliveryUrl::forPurpose` |
| `@udibo/oauth2/identity` | `CodeDeliveryHook` | `Identity\IdentityService::__construct` |
| `@udibo/oauth2/identity` | `CodeDeliveryMessage` | `Identity\CodeDeliveryMessage` |
| `@udibo/oauth2/identity` | `DeliveryHook` | `Identity\IdentityService::__construct` |
| `@udibo/oauth2/identity` | `DeliveryHooks` | `Identity\IdentityService::__construct` |
| `@udibo/oauth2/identity` | `DeliveryMessage` | `Identity\DeliveryMessage` |
| `@udibo/oauth2/identity` | `createSignInLinkBinding` | `Identity\SignInLinkBinding::create` |
| `@udibo/oauth2/identity` | `SIGN_IN_LINK_BINDING_PARAM` | `Identity\SignInLinkBinding::PARAM` |
| `@udibo/oauth2/identity` | `SignInLinkBinding` | `Identity\SignInLinkBinding` |
| `@udibo/oauth2/identity` | `verifySignInLinkBinding` | `Identity\SignInLinkBinding::verify` |
| `@udibo/oauth2/identity` | `isRecentlyAuthenticated` | `AuthenticationContext::isRecentlyAuthenticated` |
| `@udibo/oauth2/identity` | `ListableSessionService` | `Identity\ListableSessionServiceInterface` |
| `@udibo/oauth2/identity` | `RevocableSessionService` | `Identity\RevocableSessionServiceInterface` |
| `@udibo/oauth2/identity` | `SessionSummary` | `Identity\SessionSummary` |
| `@udibo/oauth2/identity` | `supportsSessionListing` | Use instanceof Identity\ListableSessionServiceInterface. |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkOptions` | `Identity\IdentityService::consumeSignInLink` |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkResult` | `Identity\SignInLinkConsumed or Identity\SignInLinkRefusal` |
| `@udibo/oauth2/identity` | `IdentityRateLimiters` | `Identity\IdentityRateLimiters` |
| `@udibo/oauth2/identity` | `IdentityService` | `Identity\IdentityService` |
| `@udibo/oauth2/identity` | `IdentityServiceOptions` | `Identity\IdentityService::__construct` |
| `@udibo/oauth2/identity` | `IdentityUser` | `Identity\IdentityUserInterface` |
| `@udibo/oauth2/identity` | `IdentityUserStore` | `Store\IdentityUserStoreInterface` |
| `@udibo/oauth2/identity` | `ReplaceCredentialBinding` | `Store\IdentityUserStoreInterface::replaceCredential` |
| `@udibo/oauth2/identity` | `UnlockAccountResult` | `Identity\AccountUnlocked or Identity\UnlockRefusal` |
| `@udibo/oauth2/identity` | `VerifyEmailInput` | `Identity\IdentityService::verifyEmail` |
| `@udibo/oauth2/identity` | `VerifyEmailResult` | `Identity\EmailVerified or Identity\LinkRefusal` |
| `@udibo/oauth2/identity` | `VerifySignInCodeResult` | `Identity\SignInCodeVerified` |
| `@udibo/oauth2/identity` | `EmailOtpService` | `Identity\EmailOtpService` |
| `@udibo/oauth2/identity` | `EmailOtpServiceOptions` | `Identity\EmailOtpService::__construct` |
| `@udibo/oauth2/identity` | `MemoryOtpStore` | `Store\MemoryOtpStore` |
| `@udibo/oauth2/identity` | `OtpRecord` | `Store\OtpRecord` |
| `@udibo/oauth2/identity` | `OtpStore` | `Store\OtpStoreInterface` |
| `@udibo/oauth2/identity` | `RequestedOtp` | `Identity\RequestedOtp` |
| `@udibo/oauth2/identity` | `RequestOtpOptions` | `Identity\EmailOtpService::request` |
| `@udibo/oauth2/identity` | `VerifyOtpOptions` | `Identity\EmailOtpService::verify` |
| `@udibo/oauth2/identity` | `VerifyOtpResult` | `Identity\VerifyOtpResult` |
| `@udibo/oauth2/identity` | `DefaultAccountLockout` | `Identity\DefaultAccountLockout` |
| `@udibo/oauth2/identity` | `AccountLockout` | `Identity\AccountLockoutInterface` |
| `@udibo/oauth2/identity` | `AccountLockoutOptions` | `Identity\DefaultAccountLockout::__construct` |
| `@udibo/oauth2/identity` | `LockoutFailureResult` | `Identity\LockoutFailureResult` |
| `@udibo/oauth2/identity` | `LockoutRecord` | `Store\LockoutRecord` |
| `@udibo/oauth2/identity` | `LockoutStatus` | `Identity\LockoutStatus` |
| `@udibo/oauth2/identity` | `LockoutStore` | `Store\LockoutStoreInterface` |
| `@udibo/oauth2/identity` | `MemoryLockoutStore` | `Store\MemoryLockoutStore` |
| `@udibo/oauth2/identity` | `MemoryLockoutStoreOptions` | `Store\MemoryLockoutStore::__construct` |
| `@udibo/oauth2/identity` | `IdentityEvent` | `Identity\IdentityEvent` |
| `@udibo/oauth2/identity` | `IdentityEventHook` | `Identity\IdentityService::__construct` |
| `@udibo/oauth2/identity` | `SignInCodeFailureReason` | `Identity\SignInCodeFailureReason` |
| `@udibo/oauth2/identity` | `SignInFailureReason` | `Identity\SignInFailureReason` |
| `@udibo/oauth2/identity` | `IdentityError` | `Identity\IdentityError` |
| `@udibo/oauth2/identity` | `IdentityErrorCode` | `Identity\IdentityErrorCode` |
| `@udibo/oauth2/identity` | `IdentityErrorOptions` | `Identity\IdentityError::__construct` |
| `@udibo/oauth2/identity` | `IdentityErrorStatus` | `Identity\IdentityErrorCode::status` |
| `@udibo/oauth2/identity` | `identityErrorStatus` | `Identity\IdentityErrorCode::status` |
| `@udibo/oauth2/identity` | `isIdentityError` | Use instanceof Identity\IdentityError. |
| `@udibo/oauth2/identity` | `MemoryRateLimitStore` | `Store\MemoryRateLimitStore` |
| `@udibo/oauth2/identity` | `DefaultRateLimiter` | `Identity\DefaultRateLimiter` |
| `@udibo/oauth2/identity` | `RateLimiter` | `Identity\RateLimiterInterface` |
| `@udibo/oauth2/identity` | `RateLimiterOptions` | `Identity\DefaultRateLimiter::__construct` |
| `@udibo/oauth2/identity` | `RateLimitResult` | `Identity\RateLimitResult` |
| `@udibo/oauth2/identity` | `RateLimitStore` | `Store\RateLimitStoreInterface` |
| `@udibo/oauth2/identity` | `CaptchaOutcome` | `Identity\CaptchaOutcome` |
| `@udibo/oauth2/identity` | `CaptchaProvider` | `Identity\CaptchaProviderInterface` |
| `@udibo/oauth2/identity` | `CaptchaVerifyContext` | `Identity\CaptchaVerifyContext` |
| `@udibo/oauth2/identity` | `CaptchaVerifyResult` | `Identity\CaptchaVerifyResult` |
| `@udibo/oauth2/identity` | `verifyCaptcha` | `Identity\CaptchaOutcome::verify` |
| `@udibo/oauth2/identity` | `VerifyCaptchaOptions` | `Identity\CaptchaOutcome::verify` |
| `@udibo/oauth2/identity` | `assertPasswordPolicy` | `Identity\PasswordPolicy::assertValid` |
| `@udibo/oauth2/identity` | `checkPasswordPolicy` | `Identity\PasswordPolicy::check` |
| `@udibo/oauth2/identity` | `PasswordPolicy` | `Identity\PasswordPolicy` |
| `@udibo/oauth2/identity` | `PasswordPolicyResult` | `Identity\PasswordPolicyResult` |
| `@udibo/oauth2/identity` | `BreachedPasswordOptions` | `Identity\BreachedPasswordValidator::__construct` |
| `@udibo/oauth2/identity` | `breachedPasswordValidator` | `Identity\BreachedPasswordValidator` |
| `@udibo/oauth2/identity/external` | `ExternalAuthError` | `Identity\ExternalAuthError` |
| `@udibo/oauth2/identity/external` | `ExternalAuthErrorCode` | `Identity\ExternalAuthErrorCode` |
| `@udibo/oauth2/identity/external` | `isExternalAuthError` | Use instanceof Identity\ExternalAuthError. |
| `@udibo/oauth2/identity/external` | `ExternalAuthorizationUrlInput` | `Identity\ExternalAuthorizationUrlInput` |
| `@udibo/oauth2/identity/external` | `ExternalAuthTransient` | `Identity\ExternalAuthTransient` |
| `@udibo/oauth2/identity/external` | `ExternalConnection` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `ExternalConnectionProvider` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `ExternalProfile` | `Identity\ExternalProfile` |
| `@udibo/oauth2/identity/external` | `ExternalProfileInput` | `Identity\ExternalProfileInput` |
| `@udibo/oauth2/identity/external` | `ExternalProvider` | `Identity\ExternalProviderInterface` |
| `@udibo/oauth2/identity/external` | `ExternalTokens` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `restoreExternalAuthTransient` | `Identity\StoredExternalAuthTransient::restore` |
| `@udibo/oauth2/identity/external` | `StoredExternalAuthTransient` | `Identity\StoredExternalAuthTransient` |
| `@udibo/oauth2/identity/external` | `storedExternalAuthTransient` | `Identity\StoredExternalAuthTransient::fromTransient` |
| `@udibo/oauth2/identity/external` | `DEFAULT_MAX_TRANSIENT_AGE_MS` | `Identity\ExternalAuthFlow::DEFAULT_MAX_TRANSIENT_AGE_MS` |
| `@udibo/oauth2/identity/external` | `ExternalAuthFinishInput` | `Identity\ExternalAuthFlow::finish` |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlow` | `Identity\ExternalAuthFlow` |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlowOptions` | `Identity\ExternalAuthFlow::__construct` |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartInput` | `Identity\ExternalAuthFlow::start` |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartResult` | `Identity\ExternalAuthStartResult` |
| `@udibo/oauth2/identity/external` | `oidcProvider` | `Identity\OidcProvider` |
| `@udibo/oauth2/identity/external` | `OidcProviderOptions` | `Identity\OidcProvider::__construct` |
| `@udibo/oauth2/identity/external` | `AzpPolicy` | `Identity\AzpPolicy` |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | `Client\MemoryDiscoveryCache::DEFAULT_MAX_ENTRIES` |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_TTL_MS` | `Client\MemoryDiscoveryCache::DEFAULT_TTL_MS` |
| `@udibo/oauth2/identity/external` | `DiscoveryCache` | `Client\DiscoveryCacheInterface` |
| `@udibo/oauth2/identity/external` | `DiscoveryCacheEntry` | `Client\DiscoveryCacheEntry` |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCache` | `Client\MemoryDiscoveryCache` |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCacheOptions` | `Client\MemoryDiscoveryCache::__construct` |
| `@udibo/oauth2/identity/external` | `googleProvider` | `Identity\GoogleProvider::create` |
| `@udibo/oauth2/identity/external` | `GoogleProviderOptions` | `Identity\GoogleProvider::create` |
| `@udibo/oauth2/identity/external` | `githubProvider` | `Identity\GithubProvider` |
| `@udibo/oauth2/identity/external` | `GithubProviderOptions` | `Identity\GithubProvider::__construct` |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapper` | `Identity\OAuth2Provider::__construct` |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapping` | `Identity\OAuth2ProfileMapping` |
| `@udibo/oauth2/identity/external` | `oauth2Provider` | `Identity\OAuth2Provider` |
| `@udibo/oauth2/identity/external` | `OAuth2ProviderOptions` | `Identity\OAuth2Provider::__construct` |
| `@udibo/oauth2/identity/external` | `OAuth2TokenResult` | `Identity\OAuth2TokenResult` |
| `@udibo/oauth2/identity/external` | `discordProvider` | `Identity\DiscordProvider::create` |
| `@udibo/oauth2/identity/external` | `DiscordProviderOptions` | `Identity\DiscordProvider::create` |
| `@udibo/oauth2/identity/external` | `microsoftProvider` | `Identity\MicrosoftProvider` |
| `@udibo/oauth2/identity/external` | `MicrosoftProviderOptions` | `Identity\MicrosoftProvider::__construct` |
| `@udibo/oauth2/identity/external` | `appleProvider` | `Identity\AppleProvider` |
| `@udibo/oauth2/identity/external` | `AppleProviderOptions` | `Identity\AppleProvider::__construct` |
| `@udibo/oauth2/identity/external` | `APPLE_AUDIENCE` | `Identity\AppleClientSecretFactory::APPLE_AUDIENCE` |
| `@udibo/oauth2/identity/external` | `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | `Identity\AppleClientSecretFactory::MAX_TTL_SECONDS` |
| `@udibo/oauth2/identity/external` | `AppleClientSecretFactory` | `Identity\AppleClientSecretFactory` |
| `@udibo/oauth2/identity/external` | `AppleClientSecretOptions` | `Identity\AppleClientSecretFactory::__construct` |
| `@udibo/oauth2/identity/external` | `createAppleClientSecretFactory` | `Identity\AppleClientSecretFactory::__construct` |
| `@udibo/oauth2/identity/external` | `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | `Identity\AppleClientSecretFactory::DEFAULT_TTL_SECONDS` |
| `@udibo/oauth2/identity/external` | `generateAppleClientSecret` | `Identity\AppleClientSecretFactory::generate` |
| `@udibo/oauth2/identity/mfa` | `buildOtpauthUri` | `Crypto\Totp::provisioningUri` |
| `@udibo/oauth2/identity/mfa` | `decodeTotpSecret` | `Crypto\Totp::decode` |
| `@udibo/oauth2/identity/mfa` | `GeneratedTotpSecret` | `Crypto\GeneratedTotpSecret` |
| `@udibo/oauth2/identity/mfa` | `generateTotpCode` | `Crypto\Totp::code` |
| `@udibo/oauth2/identity/mfa` | `GenerateTotpCodeOptions` | `Crypto\Totp::code` |
| `@udibo/oauth2/identity/mfa` | `generateTotpSecret` | `Crypto\Totp::generate` |
| `@udibo/oauth2/identity/mfa` | `OtpauthUriOptions` | `Crypto\Totp::provisioningUri` |
| `@udibo/oauth2/identity/mfa` | `TotpAlgorithm` | `Identity\MfaTotpOptions::algorithm` |
| `@udibo/oauth2/identity/mfa` | `TotpVerification` | `Crypto\Totp::verify` |
| `@udibo/oauth2/identity/mfa` | `verifyTotpCode` | `Crypto\Totp::verify` |
| `@udibo/oauth2/identity/mfa` | `VerifyTotpCodeOptions` | `Crypto\Totp::verify` |
| `@udibo/oauth2/identity/mfa` | `GeneratedRecoveryCodes` | `Identity\MfaService::regenerateRecoveryCodes` |
| `@udibo/oauth2/identity/mfa` | `generateRecoveryCodes` | `Identity\MfaService::regenerateRecoveryCodes` |
| `@udibo/oauth2/identity/mfa` | `GenerateRecoveryCodesOptions` | `Identity\MfaService::__construct` |
| `@udibo/oauth2/identity/mfa` | `hashRecoveryCode` | `Crypto\RecoveryCode::hash` |
| `@udibo/oauth2/identity/mfa` | `normalizeRecoveryCode` | `Crypto\RecoveryCode::normalize` |
| `@udibo/oauth2/identity/mfa` | `RECOVERY_CODE_LENGTH` | `Crypto\RecoveryCode::LENGTH` |
| `@udibo/oauth2/identity/mfa` | `RecoveryCodeVerification` | `Crypto\RecoveryCode::verify` |
| `@udibo/oauth2/identity/mfa` | `verifyRecoveryCode` | `Crypto\RecoveryCode::verify` |
| `@udibo/oauth2/identity/mfa` | `VerifyRecoveryCodeOptions` | `Crypto\RecoveryCode::verify` |
| `@udibo/oauth2/identity/mfa` | `MemoryMfaStore` | `Store\MemoryMfaStore` |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentConfirmation` | `Identity\MfaEnrollmentConfirmation` |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStart` | `Identity\MfaEnrollmentStart` |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStatus` | `Identity\MfaEnrollmentStatus` |
| `@udibo/oauth2/identity/mfa` | `MfaService` | `Identity\MfaService` |
| `@udibo/oauth2/identity/mfa` | `MfaServiceOptions` | `Identity\MfaService::__construct` |
| `@udibo/oauth2/identity/mfa` | `MfaStore` | `Store\MfaStoreInterface` |
| `@udibo/oauth2/identity/mfa` | `MfaTotpOptions` | `Identity\MfaTotpOptions` |
| `@udibo/oauth2/identity/mfa` | `MfaTotpRecord` | `Store\MfaTotpRecord` |
| `@udibo/oauth2/identity/mfa` | `MfaVerification` | `Identity\MfaVerified or Identity\MfaVerifyFailureReason` |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyFailureReason` | `Identity\MfaVerifyFailureReason` |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyOptions` | `Identity\MfaService::verify` |
| `@udibo/oauth2/identity/mfa` | `StartEnrollmentOptions` | `Identity\MfaService::startEnrollment` |
| `@udibo/oauth2/identity/passkeys` | `DEFAULT_PASSKEY_ALGORITHMS` | `Identity\PasskeyService::DEFAULT_ALGORITHMS` |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyAuthenticationOptions` | `Identity\PasskeyService::finishAuthentication` |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyRegistrationOptions` | `Identity\PasskeyService::finishRegistration` |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyChallengeStore` | `Store\MemoryPasskeyChallengeStore` |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyStore` | `Store\MemoryPasskeyStore` |
| `@udibo/oauth2/identity/passkeys` | `Passkey` | `Store\Passkey` |
| `@udibo/oauth2/identity/passkeys` | `PASSKEY_AMR` | `Identity\PasskeyService::PASSKEY_AMR` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAddResult` | `Store\PasskeyAddResult` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAlgorithm` | `Identity\PasskeyAlgorithm` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationOptions` | `Identity\PasskeyService::startAuthentication` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationResponse` | `Identity\PasskeyService::finishAuthentication` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyCeremony` | `Identity\PasskeyCeremony` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallenge` | `Store\PasskeyChallenge` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallengeStore` | `Store\PasskeyChallengeStoreInterface` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistration` | `Identity\PasskeyRegistered or Identity\PasskeyRegistrationFailureReason` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationFailureReason` | `Identity\PasskeyRegistrationFailureReason` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationOptions` | `Identity\PasskeyService::startRegistration` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationResponse` | `Identity\PasskeyService::finishRegistration` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRelyingParty` | `Identity\PasskeyRelyingParty` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyService` | `Identity\PasskeyService` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyServiceOptions` | `Identity\PasskeyService::__construct` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyStore` | `Store\PasskeyStoreInterface` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUse` | `Store\PasskeyUse` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUser` | `Identity\PasskeyUser` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUserVerification` | `Identity\PasskeyUserVerification` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerification` | `Identity\PasskeyVerified or Identity\PasskeyVerifyFailureReason` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerifyFailureReason` | `Identity\PasskeyVerifyFailureReason` |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyAuthenticationOptions` | `Identity\PasskeyService::startAuthentication` |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyRegistrationOptions` | `Identity\PasskeyService::startRegistration` |
| `@udibo/oauth2/identity/migration` | `LegacyPasswordVerifier` | `Identity\LegacyPasswordVerifierInterface` |
| `@udibo/oauth2/identity/migration` | `PasswordNotCheckedError` | `Identity\PasswordNotCheckedException` |
| `@udibo/oauth2/identity/migration` | `findLegacyVerifier` | `Identity\LegacyPassword::find` |
| `@udibo/oauth2/identity/migration` | `verifyLegacyPassword` | `Identity\LegacyPassword::verify` |
| `@udibo/oauth2/identity/migration` | `PhcHash` | `Crypto\Password::parsePhc` |
| `@udibo/oauth2/identity/migration` | `parsePhc` | `Crypto\Password::parsePhc` |
| `@udibo/oauth2/identity/migration` | `Pbkdf2VerifierOptions` | `Identity\Pbkdf2Verifier::__construct` |
| `@udibo/oauth2/identity/migration` | `pbkdf2Verifier` | `Identity\Pbkdf2Verifier` |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerConstructor` | `Resource\ResourceServer::__construct` |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServer` | `Resource\ResourceServer` |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerVariables` | `Resource\AuthenticatedContext` |
| `@udibo/oauth2/hono/resource-server` | `OAUTH2_CONTEXT_KEY` | `Resource\AuthenticatedContext` |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthenticateUserFn` | `Server\AuthorizationCodeGrant::user` |
| `@udibo/oauth2/hono/authorization-server` | `HonoHandleConsentFn` | `Server\AuthorizationCodeGrant::approve` |
| `@udibo/oauth2/hono/authorization-server` | `HonoRoutesOptions` | `Laravel\OAuth2Routes::mount or Symfony\OAuth2Routes::mount` |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizeHandlerOptions` | `Server\AuthorizationCodeGrant` |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServerConstructor` | `Server\AuthorizationServer::__construct` |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServer` | `Server\AuthorizationServer` |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutSubject` | `Client\LogoutTokenSubject` |
| `@udibo/oauth2/hono/bff` | `BffCallbackError` | `Bff\BffCallbackError` |
| `@udibo/oauth2/hono/bff` | `HonoBff` | `Bff\Bff` |
| `@udibo/oauth2/hono/bff` | `HonoBffBackchannelOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/hono/bff` | `HonoBffCookieOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/hono/bff` | `HonoBffCsrfOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/hono/bff` | `HonoBffOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/hono/bff` | `HonoBffPaths` | `Bff\BffPaths` |
| `@udibo/oauth2/hono/bff` | `HonoBffResourceServer` | `Resource\ResourceServer` |
| `@udibo/oauth2/hono/bff` | `SessionCookieTooLargeError` | `Bff\SessionCookieTooLarge` |
| `@udibo/oauth2/hono/bff` | `AuthRequestCookieOptions` | `Bff\EncryptedCookieAuthRequestStorage::__construct` |
| `@udibo/oauth2/hono/bff` | `AuthRequestStorageFactory` | `Bff\AuthRequestStorageFactoryInterface` |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorage` | `Bff\EncryptedCookieAuthRequestStorage` |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorageOptions` | `Bff\EncryptedCookieAuthRequestStorage::__construct` |
| `@udibo/oauth2/hono/bff` | `MemoryAuthRequestStorageFactory` | `Bff\EncryptedCookieAuthRequestStorage::__construct` |
| `@udibo/oauth2/hono/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | `Bff\BffProxy::DEFAULT_FORWARD_HEADERS` |
| `@udibo/oauth2/hono/bff` | `HonoBffProxyOptions` | `Bff\BffProxy::__construct` |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutStore` | `Bff\BackchannelLogoutStoreInterface` |
| `@udibo/oauth2/hono/bff` | `BoundedSessionStore` | `Bff\BoundedSessionStoreInterface` |
| `@udibo/oauth2/hono/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | `Bff\SessionStoreInterface::DEFAULT_MAX_AGE_SECONDS` |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStore` | `Bff\EncryptedCookieSessionStore` |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStoreOptions` | `Bff\EncryptedCookieSessionStore::__construct` |
| `@udibo/oauth2/hono/bff` | `matchesLogout` | `Client\LogoutTokenSubject::matches` |
| `@udibo/oauth2/hono/bff` | `MemorySessionStore` | `Bff\MemorySessionStore` |
| `@udibo/oauth2/hono/bff` | `MemorySessionStoreOptions` | `Bff\MemorySessionStore::__construct` |
| `@udibo/oauth2/hono/bff` | `RefreshLease` | `Bff\RefreshLeaseInterface` |
| `@udibo/oauth2/hono/bff` | `RefreshLockStore` | `Bff\RefreshLockStoreInterface` |
| `@udibo/oauth2/hono/bff` | `restoreSessionData` | `Bff\StoredSessionData::restore` |
| `@udibo/oauth2/hono/bff` | `SessionData` | `Bff\SessionData` |
| `@udibo/oauth2/hono/bff` | `SessionStore` | `Bff\SessionStoreInterface` |
| `@udibo/oauth2/hono/bff` | `sessionStoreMaxAgeMs` | `Bff\BoundedSessionStoreInterface::maxAgeSeconds` |
| `@udibo/oauth2/hono/bff` | `StoredSessionData` | `Bff\StoredSessionData` |
| `@udibo/oauth2/hono/bff` | `storedSessionData` | `Bff\StoredSessionData::fromSession` |
| `@udibo/oauth2/hono/bff` | `supportsBackchannelLogout` | `Bff\BackchannelLogoutStoreInterface` |
| `@udibo/oauth2/hono/bff/testing` | `CreateTestSessionOptions` | `Testing\BffSessionFixture::__construct` |
| `@udibo/oauth2/hono/bff/testing` | `createTestSession` | `Testing\BffSessionFixture::__construct` |
| `@udibo/oauth2/hono/bff/testing` | `CreateAuthenticatedTestSessionOptions` | `Testing\BffSessionFixture::authenticated` |
| `@udibo/oauth2/hono/bff/testing` | `createAuthenticatedTestSession` | `Testing\BffSessionFixture::authenticated` |
| `@udibo/oauth2/hono/bff/testing` | `forceTokenExpiry` | `Testing\BffSessionFixture::forceTokenExpiry` |
| `@udibo/oauth2/hono/bff/testing` | `readTestSession` | `Testing\BffSessionFixture::read` |
| `@udibo/oauth2/hono/bff/testing` | `SessionStoreContractOptions` | `Testing\Contract\SessionStoreContract` |
| `@udibo/oauth2/hono/bff/testing` | `runSessionStoreContractTests` | `Testing\Contract\SessionStoreContract` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityPaths` | `Identity\IdentityPaths` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityCsrfOptions` | `Identity\IdentityCsrfOptions` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityOptions` | `Identity\IdentityRoutes::__construct` |
| `@udibo/oauth2/hono/identity` | `honoIdentityRoutes` | `Identity\IdentityRoutes` |
| `@udibo/oauth2/hono/log` | `redactedRequestTarget` | `RequestLogger::redactedRequestTarget` |
| `@udibo/oauth2/hono/log` | `requestLogger` | `RequestLogger` |
| `@udibo/oauth2/express/bff` | `AuthRequestStorageFactory` | `Bff\AuthRequestStorageFactoryInterface` |
| `@udibo/oauth2/express/bff` | `EncryptedCookieAuthRequestStorage` | `Bff\EncryptedCookieAuthRequestStorage` |
| `@udibo/oauth2/express/bff` | `MemoryAuthRequestStorageFactory` | `Bff\EncryptedCookieAuthRequestStorage::__construct` |
| `@udibo/oauth2/express/bff` | `ExpressBffResourceServer` | `Resource\ResourceServer` |
| `@udibo/oauth2/express/bff` | `ExpressBffOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/express/bff` | `ExpressBff` | `Bff\Bff` |
| `@udibo/oauth2/express/bff` | `ExpressRequest` | Use PSR-7 ServerRequestInterface. |
| `@udibo/oauth2/express/bff` | `ExpressResponse` | Use PSR-7 ResponseInterface. |
| `@udibo/oauth2/express/bff` | `ExpressMiddleware` | Implement PSR-15 MiddlewareInterface. |
| `@udibo/oauth2/express/bff` | `ExpressBffCookieOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/express/bff` | `ExpressBffPaths` | `Bff\BffPaths` |
| `@udibo/oauth2/express/bff` | `ExpressBffCsrfOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/express/bff` | `ExpressBffBackchannelOptions` | `Bff\Bff::__construct` |
| `@udibo/oauth2/express/bff` | `BffCallbackError` | `Bff\BffCallbackError` |
| `@udibo/oauth2/express/bff` | `BackchannelLogoutSubject` | `Client\LogoutTokenSubject` |
| `@udibo/oauth2/express/bff` | `SessionCookieTooLargeError` | `Bff\SessionCookieTooLarge` |
| `@udibo/oauth2/express/bff` | `AuthRequestCookieOptions` | `Bff\EncryptedCookieAuthRequestStorage::__construct` |
| `@udibo/oauth2/express/bff` | `EncryptedCookieAuthRequestStorageOptions` | `Bff\EncryptedCookieAuthRequestStorage::__construct` |
| `@udibo/oauth2/express/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | `Bff\BffProxy::DEFAULT_FORWARD_HEADERS` |
| `@udibo/oauth2/express/bff` | `ExpressBffProxyOptions` | `Bff\BffProxy::__construct` |
| `@udibo/oauth2/express/bff` | `BackchannelLogoutStore` | `Bff\BackchannelLogoutStoreInterface` |
| `@udibo/oauth2/express/bff` | `BoundedSessionStore` | `Bff\BoundedSessionStoreInterface` |
| `@udibo/oauth2/express/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | `Bff\SessionStoreInterface::DEFAULT_MAX_AGE_SECONDS` |
| `@udibo/oauth2/express/bff` | `EncryptedCookieSessionStore` | `Bff\EncryptedCookieSessionStore` |
| `@udibo/oauth2/express/bff` | `EncryptedCookieSessionStoreOptions` | `Bff\EncryptedCookieSessionStore::__construct` |
| `@udibo/oauth2/express/bff` | `matchesLogout` | `Client\LogoutTokenSubject::matches` |
| `@udibo/oauth2/express/bff` | `MemorySessionStore` | `Bff\MemorySessionStore` |
| `@udibo/oauth2/express/bff` | `MemorySessionStoreOptions` | `Bff\MemorySessionStore::__construct` |
| `@udibo/oauth2/express/bff` | `RefreshLease` | `Bff\RefreshLeaseInterface` |
| `@udibo/oauth2/express/bff` | `RefreshLockStore` | `Bff\RefreshLockStoreInterface` |
| `@udibo/oauth2/express/bff` | `restoreSessionData` | `Bff\StoredSessionData::restore` |
| `@udibo/oauth2/express/bff` | `SessionData` | `Bff\SessionData` |
| `@udibo/oauth2/express/bff` | `SessionStore` | `Bff\SessionStoreInterface` |
| `@udibo/oauth2/express/bff` | `sessionStoreMaxAgeMs` | `Bff\BoundedSessionStoreInterface::maxAgeSeconds` |
| `@udibo/oauth2/express/bff` | `StoredSessionData` | `Bff\StoredSessionData` |
| `@udibo/oauth2/express/bff` | `storedSessionData` | `Bff\StoredSessionData::fromSession` |
| `@udibo/oauth2/express/bff` | `supportsBackchannelLogout` | `Bff\BackchannelLogoutStoreInterface` |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServerConstructor` | `Resource\ResourceServer::__construct` |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServer` | `Resource\ResourceServer` |
| `@udibo/oauth2/express/resource-server` | `ExpressMiddleware` | Implement PSR-15 MiddlewareInterface. |
| `@udibo/oauth2/express/resource-server` | `ExpressNextFunction` | Use PSR-15 RequestHandlerInterface. |
| `@udibo/oauth2/express/resource-server` | `ExpressRequest` | Use PSR-7 ServerRequestInterface. |
| `@udibo/oauth2/express/resource-server` | `ExpressResponse` | Use PSR-7 ResponseInterface. |
| `@udibo/oauth2/express/resource-server` | `OAUTH2_CONTEXT_KEY` | `Resource\AuthenticatedContext` |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthenticateUserFn` | `Server\AuthorizationCodeGrant::user` |
| `@udibo/oauth2/express/authorization-server` | `ExpressHandleConsentFn` | `Server\AuthorizationCodeGrant::approve` |
| `@udibo/oauth2/express/authorization-server` | `ExpressRoutesOptions` | `Laravel\OAuth2Routes::mount or Symfony\OAuth2Routes::mount` |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizeHandlerOptions` | `Server\AuthorizationCodeGrant` |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServerConstructor` | `Server\AuthorizationServer::__construct` |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServer` | `Server\AuthorizationServer` |
| `@udibo/oauth2/express/authorization-server` | `ExpressMiddleware` | Implement PSR-15 MiddlewareInterface. |
| `@udibo/oauth2/express/authorization-server` | `ExpressNextFunction` | Use PSR-15 RequestHandlerInterface. |
| `@udibo/oauth2/express/authorization-server` | `ExpressRequest` | Use PSR-7 ServerRequestInterface. |
| `@udibo/oauth2/express/authorization-server` | `ExpressResponse` | Use PSR-7 ResponseInterface. |
| `@udibo/oauth2/react` | `OAuth2Context` | TypeScript browser UI |
| `@udibo/oauth2/react` | `OAuth2ContextValue` | TypeScript browser UI |
| `@udibo/oauth2/react` | `OAuth2State` | TypeScript browser UI |
| `@udibo/oauth2/react` | `OAuth2Provider` | TypeScript browser UI |
| `@udibo/oauth2/react` | `OAuth2ProviderProps` | TypeScript browser UI |
| `@udibo/oauth2/react` | `useBffClient` | TypeScript browser UI |
| `@udibo/oauth2/react` | `useDirectClient` | TypeScript browser UI |
| `@udibo/oauth2/react` | `useOAuth2` | TypeScript browser UI |
| `@udibo/oauth2/react` | `UseOAuth2Result` | TypeScript browser UI |
| `@udibo/oauth2/react` | `useAuthorization` | TypeScript browser UI |
| `@udibo/oauth2/react` | `RequireAuth` | TypeScript browser UI |
| `@udibo/oauth2/react` | `RequireAuthProps` | TypeScript browser UI |
| `@udibo/oauth2/react` | `OAuth2Callback` | TypeScript browser UI |
| `@udibo/oauth2/react` | `OAuth2CallbackProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `useAuthForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFieldProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormState` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormStatus` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `UseAuthFormOptions` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AccountActionHandler` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AccountActionResult` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormErrors` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormResult` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthSubmitHandler` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `BaseAuthFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `BaseClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `PasskeyOption` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SocialProvider` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SocialProvidersProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormClassNamesProvider` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `useAuthFormClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `AuthFormClassNamesProviderProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignInForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignInFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignInLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignInValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignUpForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignUpFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignUpLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SignUpValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `RequestPasswordResetForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `RequestPasswordResetFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `RequestPasswordResetLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `RequestPasswordResetValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ResetPasswordForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ResetPasswordFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ResetPasswordLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ResetPasswordValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaEnrollmentForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaEnrollmentData` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaEnrollmentFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaEnrollmentLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaEnrollmentValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaChallengeForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaChallengeFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaChallengeLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaChallengeMethod` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `MfaChallengeValues` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `UserMenu` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `UserMenuClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `UserMenuLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `UserMenuProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SessionList` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SessionListClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SessionListItem` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SessionListLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SessionListProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `SessionListState` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `LinkedAccounts` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `LinkedAccount` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `LinkedAccountsClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `LinkedAccountsLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `LinkedAccountsProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `LinkedAccountsState` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeys` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeyCreateHandler` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeyCreateInput` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeyCreateResult` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeyItem` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeyPermissionOption` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeysClassNames` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeysLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ApiKeysProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ChangePasswordForm` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ChangePasswordFormProps` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ChangePasswordLabels` | TypeScript browser UI |
| `@udibo/oauth2/react/components` | `ChangePasswordValues` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockOAuth2ClientState` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockOAuth2Controls` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockOAuth2Client` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockBffClient` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockDirectClient` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `createMockOAuth2Client` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `createMockBffClient` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `createMockDirectClient` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockOAuth2ProviderProps` | TypeScript browser UI |
| `@udibo/oauth2/react/testing` | `MockOAuth2Provider` | TypeScript browser UI |
| `@udibo/oauth2/testing` | `ManualClock` | `Testing\ManualClock` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeService` | `Store\ReferenceTokenStore::authorizationCodes` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeServiceOptions` | `Store\ReferenceTokenStore::authorizationCodes` |
| `@udibo/oauth2/testing` | `MemoryClientService` | `Store\MemoryClientService` |
| `@udibo/oauth2/testing` | `MemoryClientServiceOptions` | `Store\MemoryClientService::__construct` |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationService` | `Store\ReferenceTokenStore::devices` |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationServiceOptions` | `Store\ReferenceTokenStore::devices` |
| `@udibo/oauth2/testing` | `MemoryTokenStore` | `Store\MemoryTokenStore` |
| `@udibo/oauth2/testing` | `MemoryTokenStoreOptions` | `Store\MemoryTokenStore::__construct` |
| `@udibo/oauth2/testing` | `MemoryUserService` | `Store\MemoryUserService` |
| `@udibo/oauth2/testing` | `MemoryUserServiceOptions` | `Store\MemoryUserService::add` |
| `@udibo/oauth2/testing` | `MemoryUserShape` | `User` |
| `@udibo/oauth2/testing` | `createMemoryAuthorizationServer` | `Testing\MemoryAuthorizationServer::__construct` |
| `@udibo/oauth2/testing` | `CreateMemoryAuthorizationServerOptions` | `Testing\MemoryAuthorizationServer::__construct` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerClientSeed` | `Testing\MemoryAuthorizationServer::__construct` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerGrants` | `Testing\MemoryAuthorizationServer::__construct` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerHarness` | `Testing\MemoryAuthorizationServer` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerUserSeed` | `Testing\MemoryAuthorizationServer::__construct` |
| `@udibo/oauth2/testing` | `createFakeTenant` | `Testing\FakeTenant::__construct` |
| `@udibo/oauth2/testing` | `FakeTenant` | `Testing\FakeTenant` |
| `@udibo/oauth2/testing` | `FakeTenantClient` | `Testing\FakeTenant::addClient` |
| `@udibo/oauth2/testing` | `FakeTenantGrant` | `Testing\FakeTenant::grant` |
| `@udibo/oauth2/testing` | `FakeTenantLinkedAccount` | `Testing\FakeTenant::linkAccount` |
| `@udibo/oauth2/testing` | `FakeTenantMachinePermission` | `Testing\FakeTenant::addClient` |
| `@udibo/oauth2/testing` | `FakeTenantMembership` | `Testing\FakeTenant::addMember` |
| `@udibo/oauth2/testing` | `FakeTenantOptions` | `Testing\FakeTenant::__construct` |
| `@udibo/oauth2/testing` | `FakeTenantOrganization` | `Testing\FakeTenant::addOrganization` |
| `@udibo/oauth2/testing` | `FakeTenantOrganizationRole` | `Testing\FakeTenant::defineOrganizationRole` |
| `@udibo/oauth2/testing` | `FakeTenantSignIn` | `Testing\FakeTenant::signInAs` |
| `@udibo/oauth2/testing` | `FakeTenantSubject` | `Testing\FakeTenant::grant` |
| `@udibo/oauth2/testing` | `FakeTenantTokenRequest` | `Testing\FakeTenant::issueAccessToken` |
| `@udibo/oauth2/testing` | `FakeTenantUser` | `Testing\FakeTenant::addUser` |
| `@udibo/oauth2/testing` | `TestPasskeyAlgorithm` | `Identity\PasskeyAlgorithm` |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticateOptions` | `Testing\TestPasskeyAuthenticator::authenticate` |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticator` | `Testing\TestPasskeyAuthenticator` |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticatorOptions` | `Testing\TestPasskeyAuthenticator::__construct` |
| `@udibo/oauth2/testing` | `TestPasskeyCredential` | `Testing\TestPasskeyCredential` |
| `@udibo/oauth2/testing` | `TestPasskeyRegisterOptions` | `Testing\TestPasskeyAuthenticator::register` |
| `@udibo/oauth2/testing/contract` | `runUserServiceContractTests` | `Testing\Contract\UserServiceContract` |
| `@udibo/oauth2/testing/contract` | `UserServiceContractOptions` | `Testing\Contract\UserServiceContract` |
| `@udibo/oauth2/testing/contract` | `ClientServiceContractOptions` | `Testing\Contract\ClientServiceContract` |
| `@udibo/oauth2/testing/contract` | `runClientServiceContractTests` | `Testing\Contract\ClientServiceContract` |
| `@udibo/oauth2/testing/contract` | `ContractTokenStore` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `runTokenStoreContractTests` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `TokenStoreContractOptions` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `runTokenGeneratorContractTests` | `Testing\Contract\TokenGeneratorContract` |
| `@udibo/oauth2/testing/contract` | `runTokenPolicyContractTests` | `Testing\Contract\TokenPolicyContract` |
| `@udibo/oauth2/testing/contract` | `TokenGeneratorContractOptions` | `Testing\Contract\TokenGeneratorContract` |
| `@udibo/oauth2/testing/contract` | `TokenPolicyContractOptions` | `Testing\Contract\TokenPolicyContract` |
| `@udibo/oauth2/testing/contract` | `runTokenExchangeContractTests` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `TokenExchangeContractOptions` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `DpopReplayStoreContractOptions` | `Testing\Contract\DpopReplayStoreContract` |
| `@udibo/oauth2/testing/contract` | `DpopTokenStorageContractOptions` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `runDpopReplayStoreContractTests` | `Testing\Contract\DpopReplayStoreContract` |
| `@udibo/oauth2/testing/contract` | `runDpopTokenStorageContractTests` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `RotationTokenStore` | `Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `runTokenRotationContractTests` | `Testing\Contract\GrantConcurrencyContract or Testing\Contract\TokenStoreContract` |
| `@udibo/oauth2/testing/contract` | `TokenRotationBarriers` | `Testing\Contract\GrantConcurrencyContract` |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractOptions` | `Testing\Contract\GrantConcurrencyContract` |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractServices` | `Testing\Contract\GrantConcurrencyContract` |
| `@udibo/oauth2/testing/contract` | `CodeExchangeBarriers` | `Testing\Contract\GrantConcurrencyContract` |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractOptions` | `Testing\Contract\CodeExchangeContract` |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractServices` | `Testing\Contract\CodeExchangeContract` |
| `@udibo/oauth2/testing/contract` | `runCodeExchangeContractTests` | `Testing\Contract\CodeExchangeContract` |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeBarriers` | `Testing\Contract\GrantConcurrencyContract` |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractOptions` | `Testing\Contract\DeviceCodeExchangeContract` |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractServices` | `Testing\Contract\DeviceCodeExchangeContract` |
| `@udibo/oauth2/testing/contract` | `runDeviceCodeExchangeContractTests` | `Testing\Contract\DeviceCodeExchangeContract` |
| `@udibo/oauth2/testing/contract` | `runTokenReaderContractTests` | `Testing\Contract\TokenReaderContract` |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractFixture` | `Testing\Contract\TokenReaderContract` |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractOptions` | `Testing\Contract\TokenReaderContract` |
| `@udibo/oauth2/testing/contract` | `AuthorizationCodeServiceContractOptions` | `Testing\Contract\AuthorizationCodeServiceContract` |
| `@udibo/oauth2/testing/contract` | `runAuthorizationCodeServiceContractTests` | `Testing\Contract\AuthorizationCodeServiceContract` |
| `@udibo/oauth2/testing/contract` | `DeviceAuthorizationServiceContractOptions` | `Testing\Contract\DeviceAuthorizationServiceContract` |
| `@udibo/oauth2/testing/contract` | `runDeviceAuthorizationServiceContractTests` | `Testing\Contract\DeviceAuthorizationServiceContract` |
| `@udibo/oauth2/testing/contract` | `MfaStoreContractOptions` | `Testing\Contract\MfaStoreContract` |
| `@udibo/oauth2/testing/contract` | `runMfaStoreContractTests` | `Testing\Contract\MfaStoreContract` |
| `@udibo/oauth2/testing/contract` | `PasskeyChallengeStoreContractOptions` | `Testing\Contract\PasskeyChallengeStoreContract` |
| `@udibo/oauth2/testing/contract` | `PasskeyStoreContractOptions` | `Testing\Contract\PasskeyStoreContract` |
| `@udibo/oauth2/testing/contract` | `runPasskeyChallengeStoreContractTests` | `Testing\Contract\PasskeyChallengeStoreContract` |
| `@udibo/oauth2/testing/contract` | `runPasskeyStoreContractTests` | `Testing\Contract\PasskeyStoreContract` |
| `@udibo/oauth2/testing/contract` | `runTokenFlowStoreContractTests` | `Testing\Contract\TokenFlowStoreContract` |
| `@udibo/oauth2/testing/contract` | `TokenFlowStoreContractOptions` | `Testing\Contract\TokenFlowStoreContract` |
| `@udibo/oauth2/testing/contract` | `OtpStoreContractOptions` | `Testing\Contract\OtpStoreContract` |
| `@udibo/oauth2/testing/contract` | `runOtpStoreContractTests` | `Testing\Contract\OtpStoreContract` |
| `@udibo/oauth2/testing/contract` | `RateLimitStoreContractOptions` | `Testing\Contract\RateLimitStoreContract` |
| `@udibo/oauth2/testing/contract` | `runRateLimitStoreContractTests` | `Testing\Contract\RateLimitStoreContract` |
| `@udibo/oauth2/testing/contract` | `LockoutStoreContractOptions` | `Testing\Contract\LockoutStoreContract` |
| `@udibo/oauth2/testing/contract` | `runLockoutStoreContractTests` | `Testing\Contract\LockoutStoreContract` |
| `@udibo/oauth2/testing/contract` | `AuthRequestStorageContractOptions` | `Testing\Contract\AuthRequestStorageContract` |
| `@udibo/oauth2/testing/contract` | `runAuthRequestStorageContractTests` | `Testing\Contract\AuthRequestStorageContract` |
| `@udibo/oauth2/testing/contract` | `DiscoveryCacheContractOptions` | `Testing\Contract\DiscoveryCacheContract` |
| `@udibo/oauth2/testing/contract` | `runDiscoveryCacheContractTests` | `Testing\Contract\DiscoveryCacheContract` |
| `@udibo/oauth2/testing/contract` | `runTenantContractTests` | `Testing\Contract\TenantContract` |
| `@udibo/oauth2/testing/contract` | `TenantContractClient` | `Testing\Contract\TenantContractClient` |
| `@udibo/oauth2/testing/contract` | `TenantContractFixture` | `Testing\Contract\TenantContractFixtureInterface` |
| `@udibo/oauth2/testing/contract` | `TenantContractMachineClientOptions` | `Testing\Contract\TenantContractFixtureInterface::addMachineClient` |
| `@udibo/oauth2/testing/contract` | `TenantContractMachinePermission` | `Testing\Contract\TenantContractFixtureInterface::addMachineClient` |
| `@udibo/oauth2/testing/contract` | `TenantContractOptions` | `Testing\Contract\TenantContract` |
| `@udibo/oauth2/testing/contract` | `TenantContractProfile` | `Testing\Contract\TenantContractFixtureInterface::addUser` |
| `@udibo/oauth2/testing/contract` | `TenantContractSignInOptions` | `Testing\Contract\TenantContractFixtureInterface::signIn` |
| `@udibo/oauth2/testing/contract` | `TenantContractTokens` | `Client\TokenBundle` |
| `@udibo/oauth2/testing/contract` | `IdentityUserContractProfile` | `Testing\Contract\IdentityUserStoreContract` |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractFixture` | `Testing\Contract\IdentityUserStoreContract` |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractOptions` | `Testing\Contract\IdentityUserStoreContract` |
| `@udibo/oauth2/testing/contract` | `runIdentityUserStoreContractTests` | `Testing\Contract\IdentityUserStoreContract` |
| `@udibo/oauth2/testing/contract` | `IdentitySessionContractState` | `Testing\Contract\ListableSessionServiceContract` |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractFixture` | `Testing\Contract\ListableSessionServiceContract` |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractOptions` | `Testing\Contract\ListableSessionServiceContract` |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractFixture` | `Testing\Contract\RevocableSessionServiceContract` |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractOptions` | `Testing\Contract\RevocableSessionServiceContract` |
| `@udibo/oauth2/testing/contract` | `runListableSessionServiceContractTests` | `Testing\Contract\ListableSessionServiceContract` |
| `@udibo/oauth2/testing/contract` | `runRevocableSessionServiceContractTests` | `Testing\Contract\RevocableSessionServiceContract` |
| `@udibo/oauth2/crypto` | `timingSafeEqualString` | Use hash_equals with the known value first. For credentials use Secret::matches. |
| `@udibo/oauth2/crypto` | `base64urlEncode` | `Crypto\Jwk::encode` |
| `@udibo/oauth2/crypto` | `base64urlDecode` | `Crypto\Jwk::decode` |
| `@udibo/oauth2/crypto` | `randomToken` | `Secret::randomToken` |
| `@udibo/oauth2/crypto` | `deriveSealKey` | `SealKey::__construct` |
| `@udibo/oauth2/crypto` | `seal` | `SealKey::seal` |
| `@udibo/oauth2/crypto` | `unseal` | `SealKey::unseal` |
| `@udibo/oauth2/crypto` | `sealJson` | `SealKey::sealJson` |
| `@udibo/oauth2/crypto` | `unsealJson` | `SealKey::unsealJson` |
| `@udibo/oauth2/crypto` | `sha256Hash` | Use hash("sha256", $bytes) for a hexadecimal digest. |
| `@udibo/oauth2/crypto` | `toArrayBuffer` | PHP strings hold bytes directly. |
| `@udibo/oauth2/clock` | `Clock` | Use PSR-20 ClockInterface. |
| `@udibo/oauth2/clock` | `systemClock` | `SystemClock` |
| `@udibo/oauth2/clock` | `epochSeconds` | Use DateTimeImmutable::getTimestamp(). |
| `@udibo/oauth2/url` | `DEFAULT_MAX_RETURN_TO_LENGTH` | `ReturnTo::DEFAULT_MAX_LENGTH` |
| `@udibo/oauth2/url` | `SafeReturnToOptions` | `ReturnTo::safe` |
| `@udibo/oauth2/url` | `safeReturnTo` | `ReturnTo::safe` |
| `@udibo/oauth2/url` | `LoginContinuationOptions` | `ReturnTo::loginContinuation` |
| `@udibo/oauth2/url` | `loginContinuation` | `ReturnTo::loginContinuation` |
