# TypeScript to Python export map

This inventory covers 888 public TypeScript exports, grouped by import path: 766 available in Python, 16 not ported with a reason, 103 browser-only, and the rest planned in the issue named. Python names are fully qualified; `from udibo import oauth2` is the usual import.

Regenerate from the repository with `node python/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints, and `tests/test_exports.py` imports every Python name an Available row gives.

## `@udibo/oauth2/server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `AccessTokenFormat` | `udibo.oauth2.AccessTokenFormat` | Available |
| `ClientCredentials` | `udibo.oauth2.ClientCredentials` | Available |
| `Client` | `udibo.oauth2.Client` | Available |
| `AuthorizeAuthenticationRequest` | `udibo.oauth2.server.AuthorizeAuthenticationRequest` | Available |
| `AuthenticationContext` | `udibo.oauth2.AuthenticationContext` | Available |
| `AuthenticationRequest` | `udibo.oauth2.AuthenticationRequest` | Available |
| `ActorClaim` | `udibo.oauth2.ActorClaim` | Available |
| `IntrospectionResponse` | `udibo.oauth2.IntrospectionResponse` | Available |
| `RefreshToken` | `udibo.oauth2.RefreshToken` | Available |
| `Token` | `udibo.oauth2.Token` | Available |
| `TokenConfirmation` | `udibo.oauth2.TokenConfirmation` | Available |
| `TokenResponse` | `udibo.oauth2.TokenResponse` | Available |
| `User` | `udibo.oauth2.User` | Available |
| `OAuth2Types` | Python parameterizes generics directly (AuthorizationServer[ClientT, UserT]); udibo.oauth2.ClientT and UserT are the type variables. | Not ported |
| `Scope` | `udibo.oauth2.Scope` | Available |
| `ScopeSyntaxError` | `udibo.oauth2.ScopeSyntaxError` | Available |
| `isSecretPlaceholder` | `udibo.oauth2.is_secret_placeholder` | Available |
| `Secret` | `udibo.oauth2.Secret` | Available |
| `SECRET_PLACEHOLDER` | `udibo.oauth2.SECRET_PLACEHOLDER` | Available |
| `SecretInput` | A parameter that takes a secret accepts a str or a Secret; no alias is needed. | Not ported |
| `Authorization` | udibo.oauth2.Authorization | Available |
| `authorizationFromClaims` | udibo.oauth2.authorization_from_claims | Available |
| `AuthorizationFailure` | udibo.oauth2.AuthorizationFailure | Available |
| `AuthorizationInit` | keyword arguments of `udibo.oauth2.Authorization` | Available |
| `OrganizationContext` | udibo.oauth2.OrganizationContext | Available |
| `OrganizationMatch` | udibo.oauth2.OrganizationMatch | Available |
| `OrganizationRequirement` | udibo.oauth2.OrganizationRequirement | Available |
| `RequireConditions` | udibo.oauth2.RequireConditions | Available |
| `AccessDeniedError` | `udibo.oauth2.AccessDeniedError` | Available |
| `AccountSelectionRequiredError` | `udibo.oauth2.AccountSelectionRequiredError` | Available |
| `AuthorizationPendingError` | `udibo.oauth2.AuthorizationPendingError` | Available |
| `ConsentRequiredError` | `udibo.oauth2.ConsentRequiredError` | Available |
| `ExpiredTokenError` | `udibo.oauth2.ExpiredTokenError` | Available |
| `InsufficientPermissionsError` | `udibo.oauth2.InsufficientPermissionsError` | Available |
| `InsufficientScopeError` | `udibo.oauth2.InsufficientScopeError` | Available |
| `InteractionRequiredError` | `udibo.oauth2.InteractionRequiredError` | Available |
| `InvalidClientError` | `udibo.oauth2.InvalidClientError` | Available |
| `InvalidDpopProofError` | `udibo.oauth2.InvalidDpopProofError` | Available |
| `InvalidGrantError` | `udibo.oauth2.InvalidGrantError` | Available |
| `InvalidRequestError` | `udibo.oauth2.InvalidRequestError` | Available |
| `InvalidScopeError` | `udibo.oauth2.InvalidScopeError` | Available |
| `InvalidTokenError` | `udibo.oauth2.InvalidTokenError` | Available |
| `InvalidTargetError` | `udibo.oauth2.InvalidTargetError` | Available |
| `isLocalOAuth2Error` | `udibo.oauth2.is_local_oauth2_error` | Available |
| `isOAuth2Error` | isinstance with `udibo.oauth2.OAuth2Error` | Available |
| `isUpstreamOAuth2Error` | `udibo.oauth2.is_upstream_error` | Available |
| `LoginRequiredError` | `udibo.oauth2.LoginRequiredError` | Available |
| `OAuth2Error` | `udibo.oauth2.OAuth2Error` | Available |
| `RequestNotSupportedError` | `udibo.oauth2.RequestNotSupportedError` | Available |
| `RequestUriNotSupportedError` | `udibo.oauth2.RequestUriNotSupportedError` | Available |
| `ServerError` | `udibo.oauth2.ServerError` | Available |
| `SlowDownError` | `udibo.oauth2.SlowDownError` | Available |
| `TemporarilyUnavailableError` | `udibo.oauth2.TemporarilyUnavailableError` | Available |
| `toOAuth2Error` | `udibo.oauth2.to_oauth2_error` | Available |
| `UnauthorizedClientError` | `udibo.oauth2.UnauthorizedClientError` | Available |
| `UnsupportedGrantTypeError` | `udibo.oauth2.UnsupportedGrantTypeError` | Available |
| `UnsupportedResponseTypeError` | `udibo.oauth2.UnsupportedResponseTypeError` | Available |
| `UnsupportedTokenTypeError` | `udibo.oauth2.UnsupportedTokenTypeError` | Available |
| `UseDpopNonceError` | `udibo.oauth2.UseDpopNonceError` | Available |
| `OAuth2ErrorClass` | Python names an error class as type[OAuth2Error]. | Not ported |
| `OAuth2ErrorOptions` | keyword arguments of `udibo.oauth2.OAuth2Error` | Available |
| `OAuth2ProblemDetailsExtensions` | OAuth2Error.to_dict returns a plain dict; the extension members are documented on OAuth2Error. | Not ported |
| `AuthenticationOutcome` | `udibo.oauth2.server.AuthenticationOutcome` | Available |
| `satisfiesAuthenticationRequest` | `udibo.oauth2.server.satisfies_authentication_request` | Available |
| `TokenReader` | `udibo.oauth2.server.TokenReader` | Available |
| `DPOP_SIGNING_ALGORITHMS` | udibo.oauth2.server.DPOP_SIGNING_ALGORITHMS | Available |
| `MemoryDpopReplayStore` | `udibo.oauth2.server.MemoryDpopReplayStore` | Available |
| `verifyDpopProof` | udibo.oauth2.server.verify_dpop_proof | Available |
| `DpopNonceOptions` | udibo.oauth2.server.DpopNonceOptions | Available |
| `DpopOptions` | udibo.oauth2.server.DpopOptions | Available |
| `DpopProof` | udibo.oauth2.server.DpopProof | Available |
| `DpopProofTarget` | udibo.oauth2.server.DpopProofTarget | Available |
| `DpopReplayStore` | `udibo.oauth2.server.DpopReplayStore` | Available |
| `checkRedirectUriPattern` | `udibo.oauth2.server.check_redirect_uri_pattern` | Available |
| `isRedirectUriPattern` | `udibo.oauth2.server.is_redirect_uri_pattern` | Available |
| `matchRedirectUri` | `udibo.oauth2.server.match_redirect_uri` | Available |
| `IsPublicSuffix` | `udibo.oauth2.server.IsPublicSuffix` | Available |
| `RedirectUriPatternRule` | `udibo.oauth2.server.RedirectUriPatternRule` | Available |
| `RedirectUriPatternViolation` | `udibo.oauth2.server.RedirectUriPatternViolation` | Available |

## `@udibo/oauth2/server/authorization`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `EndSessionContext` | `udibo.oauth2.server.EndSessionContext` | Available |
| `EndSessionResult` | `udibo.oauth2.server.EndSessionResult` | Available |
| `EndSessionFn` | `udibo.oauth2.server.EndSession` | Available |
| `UncheckedServices` | Python checks a grant's services when the server is built and on each request (TypeError naming what is missing), not in the type system. | Not ported |
| `ServedBy` | Python checks a grant's services when the server is built and on each request (TypeError naming what is missing), not in the type system. | Not ported |
| `AuthorizationServerGrants` | `udibo.oauth2.server.AuthorizationServerGrants` | Available |
| `AuthorizationServerServices` | `udibo.oauth2.server.AuthorizationServerServices` | Available |
| `AuthorizationServerContext` | `udibo.oauth2.server.AuthorizationServerContext` | Available |
| `AuthorizationServerOptions` | keyword arguments of `udibo.oauth2.server.AuthorizationServer` | Available |
| `RotatedOutRevocationEvent` | `udibo.oauth2.server.RotatedOutRevocationEvent` | Available |
| `AuthorizeAuthenticationRequest` | `udibo.oauth2.server.AuthorizeAuthenticationRequest` | Available |
| `AuthenticateUserFn` | `udibo.oauth2.server.AuthenticateUser` | Available |
| `HandleConsentFn` | `udibo.oauth2.server.HandleConsent` | Available |
| `ResolvedEndpoints` | `udibo.oauth2.server.ResolvedEndpoints` | Available |
| `EndpointKey` | `udibo.oauth2.endpoints.Endpoint` | Available |
| `BUILT_IN_GRANT_TYPES` | `udibo.oauth2.BUILT_IN_GRANT_TYPES` | Available |
| `isGrantType` | `udibo.oauth2.is_grant_type` | Available |
| `ENDPOINT_PATHS` | the `path` of each entry in `udibo.oauth2.endpoints.ENDPOINTS` | Available |
| `ENDPOINT_METHODS` | the `methods` of each entry in `udibo.oauth2.endpoints.ENDPOINTS` | Available |
| `AuthorizationServerConstructor` | Call the Python class `udibo.oauth2.server.AuthorizationServer[ClientT, UserT]` directly. | Not ported |
| `AuthorizationServer` | `udibo.oauth2.server.AuthorizationServer` | Available |
| `localAuthServerFetch` | `udibo.oauth2.server.LocalAuthServerTransport` | Available |
| `AuthenticatedClient` | `udibo.oauth2.server.AuthenticatedClient` | Available |
| `authenticateRequestClient` | `udibo.oauth2.server.authenticate_request_client` | Available |
| `ClientAuthenticationMethod` | `udibo.oauth2.server.ClientAuthenticationMethod` | Available |
| `acceptScope` | `udibo.oauth2.server.accept_scope` | Available |
| `bindingExtensions` | `udibo.oauth2.server.binding_extensions` | Available |
| `capAtFamilyExpiry` | `udibo.oauth2.server.cap_at_family_expiry` | Available |
| `generateToken` | `udibo.oauth2.server.generate_token` | Available |
| `GenerateTokenRequest` | `udibo.oauth2.server.GenerateTokenRequest` | Available |
| `Grant` | `udibo.oauth2.server.Grant` | Available |
| `GrantOptions` | keyword arguments of each grant class (`allow_refresh_token`, `clock`) | Available |
| `GrantServiceRequirements` | `udibo.oauth2.server.GrantServiceRequirements` | Available |
| `grantServiceRequirements` | `udibo.oauth2.server.grant_service_requirements` | Available |
| `GrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (a grant names the members it needs in `required_services`) | Available |
| `GrantSettings` | attributes of each grant class (`allow_refresh_token`, `clock`) | Available |
| `grantSettings` | Each grant class takes its settings as keyword arguments and keeps them as attributes; no settings helper is needed. | Not ported |
| `parseScope` | `udibo.oauth2.server.parse_scope` | Available |
| `saveIssuedToken` | `udibo.oauth2.server.save_issued_token` | Available |
| `TokenRequest` | `udibo.oauth2.server.TokenRequest` | Available |
| `TokenRequestBinding` | `udibo.oauth2.server.TokenRequestBinding` | Available |
| `AuthorizationCodeGrant` | `udibo.oauth2.server.AuthorizationCodeGrant` | Available |
| `AuthorizationCodeGrantOptions` | keyword arguments of `udibo.oauth2.server.AuthorizationCodeGrant` | Available |
| `AuthorizationCodeGrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (see `AuthorizationCodeGrant.required_services`) | Available |
| `CodeReuseEvent` | `udibo.oauth2.server.CodeReuseEvent` | Available |
| `GenerateAuthorizationCodeOptions` | keyword arguments of `udibo.oauth2.server.AuthorizationCodeGrant.generate_authorization_code` | Available |
| `ClientCredentialsGrant` | `udibo.oauth2.server.ClientCredentialsGrant` | Available |
| `ClientCredentialsGrantOptions` | keyword arguments of `udibo.oauth2.server.ClientCredentialsGrant` | Available |
| `ClientCredentialsGrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (see `ClientCredentialsGrant.required_services`) | Available |
| `checkClientTokenSizes` | udibo.oauth2.server.check_client_token_sizes | Available |
| `CheckClientTokenSizesOptions` | keyword arguments of `udibo.oauth2.server.check_client_token_sizes` | Available |
| `ClientTokenSizes` | udibo.oauth2.server.ClientTokenSizes | Available |
| `jwtTokenGenerator` | udibo.oauth2.server.jwt_token_generator | Available |
| `JwtTokenGeneratorOptions` | keyword arguments of `udibo.oauth2.server.jwt_token_generator` | Available |
| `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | udibo.oauth2.server.DEFAULT_MAX_ACCESS_TOKEN_BYTES | Available |
| `DEFAULT_MAX_ID_TOKEN_BYTES` | udibo.oauth2.server.DEFAULT_MAX_ID_TOKEN_BYTES | Available |
| `exportSigningKeyJwk` | udibo.oauth2.server.export_signing_key_jwk | Available |
| `GenerateSigningKeyOptions` | the `alg` argument of `udibo.oauth2.server.generate_signing_key` | Available |
| `generateSigningKey` | udibo.oauth2.server.generate_signing_key | Available |
| `importSigningKeyJwk` | udibo.oauth2.server.import_signing_key_jwk | Available |
| `RotatingSigningKeyProvider` | udibo.oauth2.server.RotatingSigningKeyProvider | Available |
| `RotatingSigningKeyProviderOptions` | keyword arguments of `udibo.oauth2.server.RotatingSigningKeyProvider` | Available |
| `SIGNING_ALGORITHMS` | udibo.oauth2.server.SIGNING_ALGORITHMS | Available |
| `SigningAlgorithm` | udibo.oauth2.server.SigningAlgorithm | Available |
| `SigningKey` | udibo.oauth2.server.SigningKey | Available |
| `SigningKeyProvider` | udibo.oauth2.server.SigningKeyProvider | Available |
| `signJwt` | udibo.oauth2.server.sign_jwt | Available |
| `StaticSigningKeyProvider` | udibo.oauth2.server.StaticSigningKeyProvider | Available |
| `JwtAccessTokenClient` | `udibo.oauth2.Client` (its `access_token_format` and `access_token_signed_response_alg`) | Available |
| `TokenSize` | udibo.oauth2.server.TokenSize | Available |
| `verifyJwt` | udibo.oauth2.server.verify_jwt | Available |
| `VerifyJwtOptions` | keyword arguments of `udibo.oauth2.server.verify_jwt` | Available |
| `RefreshTokenGrant` | `udibo.oauth2.server.RefreshTokenGrant` | Available |
| `RefreshTokenGrantOptions` | keyword arguments of `udibo.oauth2.server.RefreshTokenGrant` | Available |
| `RefreshTokenGrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (see `RefreshTokenGrant.required_services`) | Available |
| `TokenReuseEvent` | `udibo.oauth2.server.TokenReuseEvent` | Available |
| `PasswordGrant` | `udibo.oauth2.server.PasswordGrant` | Available |
| `PasswordGrantOptions` | keyword arguments of `udibo.oauth2.server.PasswordGrant` | Available |
| `PasswordGrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (see `PasswordGrant.required_services`) | Available |
| `DeviceAuthorizationGrant` | `udibo.oauth2.server.DeviceAuthorizationGrant` | Available |
| `DeviceAuthorizationGrantOptions` | keyword arguments of `udibo.oauth2.server.DeviceAuthorizationGrant` | Available |
| `DeviceAuthorizationGrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (see `DeviceAuthorizationGrant.required_services`) | Available |
| `TokenExchangeGrant` | `udibo.oauth2.server.TokenExchangeGrant` | Available |
| `TokenExchangeContext` | `udibo.oauth2.server.TokenExchangeContext` | Available |
| `TokenExchangeEvent` | `udibo.oauth2.server.TokenExchangeEvent` | Available |
| `TokenExchangeGrantOptions` | keyword arguments of `udibo.oauth2.server.TokenExchangeGrant` | Available |
| `TokenExchangeGrantServices` | `udibo.oauth2.server.AuthorizationServerServices` (see `TokenExchangeGrant.required_services`) | Available |
| `AccessTokenExtensions` | `udibo.oauth2.server.AccessTokenExtensions` | Available |
| `AccessTokenRequest` | `udibo.oauth2.server.AccessTokenRequest` | Available |
| `AuthorizationCodeTokenStore` | `udibo.oauth2.server.AuthorizationCodeTokenStore` | Available |
| `CodeExchange` | `udibo.oauth2.server.CodeExchange` | Available |
| `defaultTokenPolicy` | `udibo.oauth2.server.default_token_policy` | Available |
| `DefaultTokenPolicyOptions` | keyword arguments of `udibo.oauth2.server.default_token_policy` | Available |
| `DeviceCodeTokenStore` | `udibo.oauth2.server.DeviceCodeTokenStore` | Available |
| `opaqueTokenGenerator` | `udibo.oauth2.server.opaque_token_generator` | Available |
| `RefreshTokenRequest` | `udibo.oauth2.server.RefreshTokenRequest` | Available |
| `RefreshTokenStore` | `udibo.oauth2.server.RefreshTokenStore` | Available |
| `ResourcePolicy` | `udibo.oauth2.server.ResourcePolicy` | Available |
| `ResourcePolicyContext` | `udibo.oauth2.server.ResourcePolicyContext` | Available |
| `ScopeDecision` | `udibo.oauth2.server.ScopeDecision` | Available |
| `TokenGenerator` | `udibo.oauth2.server.TokenGenerator` | Available |
| `TokenPolicy` | `udibo.oauth2.server.TokenPolicy` | Available |
| `TokenStore` | `udibo.oauth2.server.TokenStore` | Available |
| `TokenTypeHint` | `udibo.oauth2.server.TokenTypeHint` | Available |
| `ClientService` | `udibo.oauth2.server.ClientService` | Available |
| `AuthorizationCodeServiceDefaults` | `udibo.oauth2.server.AuthorizationCodeServiceDefaults` | Available |
| `authorizationCodeServiceDefaults` | `udibo.oauth2.server.authorization_code_service_defaults` | Available |
| `AuthorizationCodeServiceDefaultsOptions` | keyword arguments of `udibo.oauth2.server.authorization_code_service_defaults` | Available |
| `AuthorizationCodeService` | `udibo.oauth2.server.AuthorizationCodeService` | Available |
| `DeviceAuthorizationKey` | `udibo.oauth2.server.DeviceAuthorizationKey` | Available |
| `DeviceAuthorizationService` | `udibo.oauth2.server.DeviceAuthorizationService` | Available |
| `deviceAuthorizationKey` | `udibo.oauth2.server.device_authorization_key` | Available |
| `UserService` | `udibo.oauth2.server.UserService` | Available |
| `AuthorizationCode` | `udibo.oauth2.AuthorizationCode` | Available |
| `AuthorizeParameters` | `udibo.oauth2.AuthorizeParameters` | Available |
| `AuthenticationRequest` | `udibo.oauth2.AuthenticationRequest` | Available |
| `AuthenticationOutcome` | `udibo.oauth2.server.AuthenticationOutcome` | Available |
| `satisfiesAuthenticationRequest` | `udibo.oauth2.server.satisfies_authentication_request` | Available |
| `DeviceAuthorization` | `udibo.oauth2.DeviceAuthorization` | Available |
| `AuthorizationServerMetadata` | `udibo.oauth2.AuthorizationServerMetadata` | Available |
| `DeviceAuthorizationResponse` | `udibo.oauth2.DeviceAuthorizationResponse` | Available |
| `ErrorResponse` | the dict from `udibo.oauth2.OAuth2Error.to_oauth2_dict` | Available |
| `OAuth2ErrorCode` | `udibo.oauth2.ErrorCode` | Available |
| `challengeMethods` | `udibo.oauth2.pkce.CHALLENGE_METHODS` | Available |
| `CODE_VERIFIER_MAX_LENGTH` | `udibo.oauth2.pkce.CODE_VERIFIER_MAX_LENGTH` | Available |
| `CODE_VERIFIER_MIN_LENGTH` | `udibo.oauth2.pkce.CODE_VERIFIER_MIN_LENGTH` | Available |
| `CODE_VERIFIER_PATTERN` | `udibo.oauth2.pkce.CODE_VERIFIER_PATTERN` | Available |
| `generateCodeChallenge` | `udibo.oauth2.pkce.s256_challenge` | Available |
| `generateCodeVerifier` | `udibo.oauth2.pkce.generate_code_verifier` | Available |
| `generateState` | `udibo.oauth2.pkce.generate_state` | Available |
| `getChallengeMethod` | `udibo.oauth2.pkce.get_challenge_method` | Available |
| `validateCodeChallenge` | `udibo.oauth2.pkce.validate_code_challenge` | Available |
| `validateCodeVerifier` | `udibo.oauth2.pkce.validate_code_verifier` | Available |
| `verifyCodeChallenge` | `udibo.oauth2.pkce.verify_code_challenge` | Available |
| `ChallengeMethod` | `udibo.oauth2.pkce.ChallengeMethod` | Available |
| `ChallengeMethods` | a mapping of names to `udibo.oauth2.pkce.ChallengeMethod` | Available |
| `encodeBasicAuth` | `udibo.oauth2.encode_basic_auth` | Available |
| `parseBasicAuth` | `udibo.oauth2.parse_basic_auth` | Available |
| `tryParseBasicAuth` | `udibo.oauth2.try_parse_basic_auth` | Available |
| `BasicAuth` | `udibo.oauth2.BasicAuth` | Available |
| `checkRedirectUriPattern` | `udibo.oauth2.server.check_redirect_uri_pattern` | Available |
| `isRedirectUriPattern` | `udibo.oauth2.server.is_redirect_uri_pattern` | Available |
| `matchRedirectUri` | `udibo.oauth2.server.match_redirect_uri` | Available |
| `IsPublicSuffix` | `udibo.oauth2.server.IsPublicSuffix` | Available |
| `RedirectUriPatternRule` | `udibo.oauth2.server.RedirectUriPatternRule` | Available |
| `RedirectUriPatternViolation` | `udibo.oauth2.server.RedirectUriPatternViolation` | Available |

## `@udibo/oauth2/server/resource`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `BEARER_TOKEN` | udibo.oauth2.server.BEARER_TOKEN | Available |
| `DPOP_TOKEN` | udibo.oauth2.server.DPOP_TOKEN | Available |
| `ResourceServerServices` | udibo.oauth2.server.ResourceServerServices | Available |
| `ResourceServerContext` | udibo.oauth2.server.ResourceServerContext | Available |
| `ResourceServerOptions` | keyword arguments of `udibo.oauth2.server.ResourceServer` | Available |
| `AuthenticatedContext` | udibo.oauth2.server.AuthenticatedContext | Available |
| `ResourceServerConstructor` | Call the Python class `udibo.oauth2.server.ResourceServer[ClientT, UserT]` directly. | Not ported |
| `ResourceServer` | udibo.oauth2.server.ResourceServer | Available |
| `CombinedTokenReader` | udibo.oauth2.server.CombinedTokenReader | Available |
| `CombinedTokenReaderOptions` | keyword arguments of `udibo.oauth2.server.CombinedTokenReader` | Available |
| `IntrospectionTokenReader` | udibo.oauth2.server.IntrospectionTokenReader | Available |
| `IntrospectionTokenReaderOptions` | keyword arguments of `udibo.oauth2.server.IntrospectionTokenReader` | Available |
| `JwksTokenReader` | udibo.oauth2.server.JwksTokenReader | Available |
| `JwksTokenReaderOptions` | keyword arguments of `udibo.oauth2.server.JwksTokenReader` | Available |
| `JwtAccessTokenClaims` | udibo.oauth2.server.JwtAccessTokenClaims | Available |

## `@udibo/oauth2/server/public-suffix`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `isPublicSuffix` | `udibo.oauth2.server.public_suffix.is_public_suffix` | Available |
| `publicSuffixListInfo` | `udibo.oauth2.server.public_suffix.PUBLIC_SUFFIX_LIST_INFO` | Available |

## `@udibo/oauth2/client`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `BaseLoginOptions` | keyword arguments of `udibo.oauth2.client.OAuth2Client.login` | Available |
| `BaseOptions` | A Python client takes an HttpTransport (`transport=`) in place of a fetch function. | Not ported |
| `LoginRedirect` | `udibo.oauth2.client.LoginRedirect` | Available |
| `LogoutOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.logout` | Available |
| `LogoutRedirect` | `udibo.oauth2.client.LogoutRedirect` | Available |
| `OAuth2Client` | `udibo.oauth2.client.OAuth2Client` | Available |
| `SessionState` | `udibo.oauth2.client.SessionState` | Available |
| `SIGNED_OUT` | `udibo.oauth2.client.SIGNED_OUT` | Available |
| `UserInfoClaims` | `udibo.oauth2.client.UserInfoClaims` | Available |
| `BffClient` | `udibo.oauth2.client.BffClient` | Available |
| `BffClientOptions` | keyword arguments of `udibo.oauth2.client.BffClient` (`csrf_header` is `udibo.oauth2.client.BffCsrfHeader`) | Available |
| `BffEndpoints` | `udibo.oauth2.client.BffEndpoints` | Available |
| `AuthorizationCallbackResult` | `udibo.oauth2.client.AuthorizationCallbackResult` | Available |
| `AuthorizationRedirect` | `udibo.oauth2.client.AuthorizationRedirect` | Available |
| `AuthorizedRequest` | arguments of `udibo.oauth2.client.DirectClient.get_authorization_headers` | Available |
| `AuthorizationServerEndpoints` | `udibo.oauth2.client.AuthorizationServerEndpoints` | Available |
| `DeviceAuthorizationOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.start_device_authorization` | Available |
| `DirectClient` | `udibo.oauth2.client.DirectClient` | Available |
| `DirectClientOptions` | keyword arguments of `udibo.oauth2.client.DirectClient` | Available |
| `ExchangeOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.exchange_authorization_code` | Available |
| `RefreshExchangeOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.exchange_refresh_token` | Available |
| `ExchangeResult` | `udibo.oauth2.client.ExchangeResult` | Available |
| `IntrospectionResult` | `udibo.oauth2.IntrospectionResponse` | Available |
| `LoginOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.login` | Available |
| `LogoutTokenSubject` | `udibo.oauth2.client.LogoutTokenSubject` | Available |
| `PollDeviceTokenOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.poll_device_token` | Available |
| `PrivateNetworkRefusedError` | `udibo.oauth2.client.PrivateNetworkRefusedError` | Available |
| `VerifyIssuerOptions` | keyword arguments of `udibo.oauth2.client.DirectClient.verify_authorization_response_issuer` | Available |
| `createDpopProof` | `udibo.oauth2.client.create_dpop_proof` | Available |
| `DpopKey` | `udibo.oauth2.client.DpopKey` | Available |
| `DpopProofClaims` | `udibo.oauth2.client.DpopProofClaims` | Available |
| `generateDpopKey` | `udibo.oauth2.client.generate_dpop_key` | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | `udibo.oauth2.client.DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Available |
| `DEFAULT_DISCOVERY_TTL_MS` | `udibo.oauth2.client.DEFAULT_DISCOVERY_TTL` (a `timedelta`) | Available |
| `DiscoveryCache` | `udibo.oauth2.client.DiscoveryCache` | Available |
| `DiscoveryCacheEntry` | `udibo.oauth2.client.DiscoveryCacheEntry` | Available |
| `MemoryDiscoveryCache` | `udibo.oauth2.client.MemoryDiscoveryCache` | Available |
| `MemoryDiscoveryCacheOptions` | keyword arguments of `udibo.oauth2.client.MemoryDiscoveryCache` | Available |
| `AuthenticatedEvent` | `udibo.oauth2.client.AuthenticatedEvent` | Available |
| `ErrorEvent` | `udibo.oauth2.client.ErrorEvent` | Available |
| `LoggedOutEvent` | `udibo.oauth2.client.LoggedOutEvent` | Available |
| `OAuth2ClientEvent` | `udibo.oauth2.client.OAuth2ClientEvent` | Available |
| `OAuth2ClientEventListener` | `udibo.oauth2.client.OAuth2ClientEventListener` | Available |
| `TokenRefreshedEvent` | `udibo.oauth2.client.TokenRefreshedEvent` | Available |
| `AuthRequestRecord` | `udibo.oauth2.client.AuthRequestRecord` | Available |
| `AuthRequestStorage` | `udibo.oauth2.client.AuthRequestStorage` | Available |
| `MemoryAuthRequestStorage` | `udibo.oauth2.client.MemoryAuthRequestStorage` | Available |
| `MemoryAuthRequestStorageOptions` | keyword arguments of `udibo.oauth2.client.MemoryAuthRequestStorage` | Available |
| `MemoryRefreshTokenStorage` | `udibo.oauth2.client.MemoryRefreshTokenStorage` | Available |
| `MemoryTokenStorage` | `udibo.oauth2.client.MemoryTokenStorage` | Available |
| `RefreshTokenStorage` | `udibo.oauth2.client.RefreshTokenStorage` | Available |
| `restoreAuthRequestRecord` | `udibo.oauth2.client.restore_auth_request_record` | Available |
| `restoreTokenBundle` | `udibo.oauth2.client.restore_token_bundle` | Available |
| `StoredAuthRequestRecord` | `udibo.oauth2.client.StoredAuthRequestRecord` | Available |
| `storedAuthRequestRecord` | `udibo.oauth2.client.stored_auth_request_record` | Available |
| `StoredTokenBundle` | `udibo.oauth2.client.StoredTokenBundle` | Available |
| `storedTokenBundle` | `udibo.oauth2.client.stored_token_bundle` | Available |
| `TokenBundle` | `udibo.oauth2.client.TokenBundle` | Available |
| `TokenStorage` | `udibo.oauth2.client.TokenStorage` | Available |
| `isSecretPlaceholder` | `udibo.oauth2.is_secret_placeholder` | Available |
| `Secret` | `udibo.oauth2.Secret` | Available |
| `SECRET_PLACEHOLDER` | `udibo.oauth2.SECRET_PLACEHOLDER` | Available |
| `SecretInput` | A parameter that takes a secret accepts a str or a Secret; no alias is needed. | Not ported |
| `checkPermissions` | `udibo.oauth2.client.check_permissions` | Available |
| `CheckPermissionsOptions` | keyword arguments of `udibo.oauth2.client.check_permissions` | Available |
| `CheckPermissionsResult` | `udibo.oauth2.client.CheckPermissionsResult` | Available |
| `CheckResource` | `udibo.oauth2.client.CheckResource` | Available |
| `Authorization` | udibo.oauth2.Authorization | Available |
| `authorizationFromClaims` | udibo.oauth2.authorization_from_claims | Available |
| `OrganizationContext` | udibo.oauth2.OrganizationContext | Available |
| `OrganizationMatch` | udibo.oauth2.OrganizationMatch | Available |
| `OrganizationRequirement` | udibo.oauth2.OrganizationRequirement | Available |
| `isLocalOAuth2Error` | `udibo.oauth2.is_local_oauth2_error` | Available |
| `isOAuth2Error` | isinstance with `udibo.oauth2.OAuth2Error` | Available |
| `isUpstreamOAuth2Error` | `udibo.oauth2.is_upstream_error` | Available |
| `OAuth2Error` | `udibo.oauth2.OAuth2Error` | Available |
| `IndexedDBRefreshTokenStorage` | Browser API | TypeScript |
| `IndexedDBRefreshTokenStorageOptions` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorage` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorageOptions` | Browser API | TypeScript |

## `@udibo/oauth2/identity`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `DEFAULT_PBKDF2_ITERATIONS` | `udibo.oauth2.identity.DEFAULT_PBKDF2_ITERATIONS` | Available |
| `generateSalt` | `udibo.oauth2.identity.generate_salt` | Available |
| `hashPassword` | `udibo.oauth2.identity.hash_password` | Available |
| `LEGACY_PBKDF2_ITERATIONS` | `udibo.oauth2.identity.LEGACY_PBKDF2_ITERATIONS` | Available |
| `PasswordCredential` | `udibo.oauth2.identity.PasswordCredential` | Available |
| `PasswordHasher` | `udibo.oauth2.identity.PasswordHasher` | Available |
| `PasswordHashParams` | `udibo.oauth2.identity.PasswordHashParams` | Available |
| `PasswordIdentityService` | `udibo.oauth2.identity.Pbkdf2PasswordHasher` | Available |
| `PasswordIdentityServiceOptions` | keyword arguments of `udibo.oauth2.identity.Pbkdf2PasswordHasher` | Available |
| `PBKDF2_SHA256` | `udibo.oauth2.identity.PBKDF2_SHA256` | Available |
| `verifyPassword` | `udibo.oauth2.identity.verify_password` | Available |
| `classifyIdentifier` | `udibo.oauth2.text.classify_identifier` (returns the kind and the trimmed value) | Available |
| `createIdentifierResolver` | `udibo.oauth2.identity.create_identifier_resolver` | Available |
| `IdentifierKind` | `udibo.oauth2.text.IdentifierKind` | Available |
| `IdentifierLookups` | keyword arguments of `udibo.oauth2.identity.create_identifier_resolver` | Available |
| `CreatedToken` | `udibo.oauth2.identity.CreatedToken` | Available |
| `CreateTokenOptions` | keyword arguments of `udibo.oauth2.identity.TokenFlowService.create` | Available |
| `MemoryTokenFlowStore` | `udibo.oauth2.identity.MemoryTokenFlowStore` | Available |
| `ResolvedToken` | `udibo.oauth2.identity.ResolvedToken` | Available |
| `TokenFlowRecord` | `udibo.oauth2.identity.TokenFlowRecord` | Available |
| `TokenFlowService` | `udibo.oauth2.identity.TokenFlowService` | Available |
| `TokenFlowServiceOptions` | keyword arguments of `udibo.oauth2.identity.TokenFlowService` | Available |
| `TokenFlowStore` | `udibo.oauth2.identity.TokenFlowStore` | Available |
| `TokenPurpose` | `udibo.oauth2.identity.TokenPurpose` | Available |
| `TokenStatus` | `udibo.oauth2.identity.TokenStatus` | Available |
| `buildResetUrl` | `udibo.oauth2.identity.build_reset_url` | Available |
| `buildSignInUrl` | `udibo.oauth2.identity.build_sign_in_url` | Available |
| `buildTokenUrl` | `udibo.oauth2.identity.build_token_url` | Available |
| `buildUnlockUrl` | `udibo.oauth2.identity.build_unlock_url` | Available |
| `buildVerificationUrl` | `udibo.oauth2.identity.build_verification_url` | Available |
| `CodeDeliveryHook` | `udibo.oauth2.identity.CodeDeliveryHook` | Available |
| `CodeDeliveryMessage` | `udibo.oauth2.identity.CodeDeliveryMessage` | Available |
| `DeliveryHook` | `udibo.oauth2.identity.DeliveryHook` | Available |
| `DeliveryHooks` | `udibo.oauth2.identity.DeliveryHooks` | Available |
| `DeliveryMessage` | `udibo.oauth2.identity.DeliveryMessage` | Available |
| `createSignInLinkBinding` | `udibo.oauth2.identity.create_sign_in_link_binding` | Available |
| `SIGN_IN_LINK_BINDING_PARAM` | `udibo.oauth2.identity.SIGN_IN_LINK_BINDING_PARAM` | Available |
| `SignInLinkBinding` | `udibo.oauth2.identity.SignInLinkBinding` | Available |
| `verifySignInLinkBinding` | `udibo.oauth2.identity.verify_sign_in_link_binding` | Available |
| `isRecentlyAuthenticated` | `udibo.oauth2.identity.is_recently_authenticated` | Available |
| `ListableSessionService` | `udibo.oauth2.identity.ListableSessionService` | Available |
| `RevocableSessionService` | `udibo.oauth2.identity.RevocableSessionService` | Available |
| `SessionSummary` | `udibo.oauth2.identity.SessionSummary` | Available |
| `supportsSessionListing` | `udibo.oauth2.identity.supports_session_listing` | Available |
| `ConsumeSignInLinkOptions` | keyword arguments of `udibo.oauth2.identity.IdentityService.consume_sign_in_link` | Available |
| `ConsumeSignInLinkResult` | `udibo.oauth2.identity.ConsumeSignInLinkResult` | Available |
| `IdentityRateLimiters` | `udibo.oauth2.identity.IdentityRateLimiters` | Available |
| `IdentityService` | `udibo.oauth2.identity.IdentityService` | Available |
| `IdentityServiceOptions` | keyword arguments of `udibo.oauth2.identity.IdentityService` | Available |
| `IdentityUser` | `udibo.oauth2.identity.IdentityUser` | Available |
| `IdentityUserStore` | `udibo.oauth2.identity.IdentityUserStore` | Available |
| `ReplaceCredentialBinding` | `udibo.oauth2.identity.ReplaceCredentialBinding` | Available |
| `UnlockAccountResult` | `udibo.oauth2.identity.UnlockAccountResult` | Available |
| `VerifyEmailInput` | arguments of `udibo.oauth2.identity.IdentityService.verify_email` | Available |
| `VerifyEmailResult` | `udibo.oauth2.identity.VerifyEmailResult` | Available |
| `VerifySignInCodeResult` | `udibo.oauth2.identity.SignInCodeVerified` or `None` | Available |
| `EmailOtpService` | `udibo.oauth2.identity.EmailOtpService` | Available |
| `EmailOtpServiceOptions` | keyword arguments of `udibo.oauth2.identity.EmailOtpService` | Available |
| `MemoryOtpStore` | `udibo.oauth2.identity.MemoryOtpStore` | Available |
| `OtpRecord` | `udibo.oauth2.identity.OtpRecord` | Available |
| `OtpStore` | `udibo.oauth2.identity.OtpStore` | Available |
| `RequestedOtp` | `udibo.oauth2.identity.RequestedOtp` | Available |
| `RequestOtpOptions` | keyword arguments of `udibo.oauth2.identity.EmailOtpService.request` | Available |
| `VerifyOtpOptions` | keyword arguments of `udibo.oauth2.identity.EmailOtpService.verify` | Available |
| `VerifyOtpResult` | `udibo.oauth2.identity.VerifyOtpResult` | Available |
| `DefaultAccountLockout` | `udibo.oauth2.identity.DefaultAccountLockout` | Available |
| `AccountLockout` | `udibo.oauth2.identity.AccountLockout` | Available |
| `AccountLockoutOptions` | keyword arguments of `udibo.oauth2.identity.DefaultAccountLockout` | Available |
| `LockoutFailureResult` | `udibo.oauth2.identity.LockoutFailureResult` | Available |
| `LockoutRecord` | `udibo.oauth2.identity.LockoutRecord` | Available |
| `LockoutStatus` | `udibo.oauth2.identity.LockoutStatus` | Available |
| `LockoutStore` | `udibo.oauth2.identity.LockoutStore` | Available |
| `MemoryLockoutStore` | `udibo.oauth2.identity.MemoryLockoutStore` | Available |
| `MemoryLockoutStoreOptions` | keyword arguments of `udibo.oauth2.identity.MemoryLockoutStore` | Available |
| `IdentityEvent` | `udibo.oauth2.identity.IdentityEvent` (a union of frozen dataclasses in `udibo.oauth2.identity.events`) | Available |
| `IdentityEventHook` | `udibo.oauth2.identity.IdentityEventHook` | Available |
| `SignInCodeFailureReason` | `udibo.oauth2.identity.events.SignInCodeFailureReason` | Available |
| `SignInFailureReason` | `udibo.oauth2.identity.events.SignInFailureReason` | Available |
| `IdentityError` | `udibo.oauth2.identity.IdentityError` | Available |
| `IdentityErrorCode` | `udibo.oauth2.identity.IdentityErrorCode` | Available |
| `IdentityErrorOptions` | keyword arguments of `udibo.oauth2.identity.IdentityError` | Available |
| `IdentityErrorStatus` | identity_error_status returns an int; Python has no literal type for the six statuses. | Not ported |
| `identityErrorStatus` | `udibo.oauth2.identity.identity_error_status` | Available |
| `isIdentityError` | Use isinstance(error, IdentityError). | Not ported |
| `MemoryRateLimitStore` | `udibo.oauth2.identity.MemoryRateLimitStore` | Available |
| `DefaultRateLimiter` | `udibo.oauth2.identity.DefaultRateLimiter` | Available |
| `RateLimiter` | `udibo.oauth2.identity.RateLimiter` | Available |
| `RateLimiterOptions` | keyword arguments of `udibo.oauth2.identity.DefaultRateLimiter` | Available |
| `RateLimitResult` | `udibo.oauth2.identity.RateLimitResult` | Available |
| `RateLimitStore` | `udibo.oauth2.identity.RateLimitStore` | Available |
| `CaptchaOutcome` | `udibo.oauth2.identity.CaptchaOutcome` | Available |
| `CaptchaProvider` | `udibo.oauth2.identity.CaptchaProvider` | Available |
| `CaptchaVerifyContext` | `udibo.oauth2.identity.CaptchaVerifyContext` | Available |
| `CaptchaVerifyResult` | `udibo.oauth2.identity.CaptchaVerifyResult` | Available |
| `verifyCaptcha` | `udibo.oauth2.identity.verify_captcha` | Available |
| `VerifyCaptchaOptions` | arguments of `udibo.oauth2.identity.verify_captcha` | Available |
| `assertPasswordPolicy` | `udibo.oauth2.identity.assert_password_policy` | Available |
| `checkPasswordPolicy` | `udibo.oauth2.identity.check_password_policy` | Available |
| `PasswordPolicy` | `udibo.oauth2.identity.PasswordPolicy` | Available |
| `PasswordPolicyResult` | `udibo.oauth2.identity.PasswordPolicyResult` | Available |
| `BreachedPasswordOptions` | keyword arguments of `udibo.oauth2.identity.breached_password_validator` | Available |
| `breachedPasswordValidator` | `udibo.oauth2.identity.breached_password_validator` | Available |

## `@udibo/oauth2/identity/external`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ExternalAuthError` | `udibo.oauth2.identity.external.ExternalAuthError` | Available |
| `ExternalAuthErrorCode` | `udibo.oauth2.identity.external.ExternalAuthErrorCode` | Available |
| `isExternalAuthError` | Use isinstance(error, ExternalAuthError). | Not ported |
| `ExternalAuthorizationUrlInput` | `udibo.oauth2.identity.external.ExternalAuthorizationUrlInput` | Available |
| `ExternalAuthTransient` | `udibo.oauth2.identity.external.ExternalAuthTransient` (`created_at` is a datetime) | Available |
| `ExternalConnection` | Planned | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `ExternalConnectionProvider` | Planned | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `ExternalProfile` | `udibo.oauth2.identity.external.ExternalProfile` | Available |
| `ExternalProfileInput` | `udibo.oauth2.identity.external.ExternalProfileInput` | Available |
| `ExternalProvider` | `udibo.oauth2.identity.external.ExternalProvider` | Available |
| `ExternalTokens` | Planned | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `restoreExternalAuthTransient` | `udibo.oauth2.identity.external.restore_external_auth_transient` | Available |
| `StoredExternalAuthTransient` | `udibo.oauth2.identity.external.StoredExternalAuthTransient` | Available |
| `storedExternalAuthTransient` | `udibo.oauth2.identity.external.stored_external_auth_transient` | Available |
| `DEFAULT_MAX_TRANSIENT_AGE_MS` | `udibo.oauth2.identity.external.DEFAULT_MAX_TRANSIENT_AGE` (a `timedelta`) | Available |
| `ExternalAuthFinishInput` | keyword arguments of `udibo.oauth2.identity.external.ExternalAuthFlow.finish` | Available |
| `ExternalAuthFlow` | `udibo.oauth2.identity.external.ExternalAuthFlow` | Available |
| `ExternalAuthFlowOptions` | keyword arguments of `udibo.oauth2.identity.external.ExternalAuthFlow` | Available |
| `ExternalAuthStartInput` | keyword arguments of `udibo.oauth2.identity.external.ExternalAuthFlow.start` | Available |
| `ExternalAuthStartResult` | `udibo.oauth2.identity.external.ExternalAuthStartResult` | Available |
| `oidcProvider` | `udibo.oauth2.identity.external.oidc_provider` | Available |
| `OidcProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.oidc_provider` | Available |
| `AzpPolicy` | `udibo.oauth2.identity.external.AzpPolicy` | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | `udibo.oauth2.client.DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | Available |
| `DEFAULT_DISCOVERY_TTL_MS` | `udibo.oauth2.client.DEFAULT_DISCOVERY_TTL` (a `timedelta`) | Available |
| `DiscoveryCache` | `udibo.oauth2.client.DiscoveryCache` | Available |
| `DiscoveryCacheEntry` | `udibo.oauth2.client.DiscoveryCacheEntry` | Available |
| `MemoryDiscoveryCache` | `udibo.oauth2.client.MemoryDiscoveryCache` | Available |
| `MemoryDiscoveryCacheOptions` | keyword arguments of `udibo.oauth2.client.MemoryDiscoveryCache` | Available |
| `googleProvider` | `udibo.oauth2.identity.external.google_provider` | Available |
| `GoogleProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.google_provider` | Available |
| `githubProvider` | `udibo.oauth2.identity.external.github_provider` | Available |
| `GithubProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.github_provider` | Available |
| `OAuth2ProfileMapper` | `udibo.oauth2.identity.external.OAuth2ProfileMapper` | Available |
| `OAuth2ProfileMapping` | `udibo.oauth2.identity.external.OAuth2ProfileMapping` | Available |
| `oauth2Provider` | `udibo.oauth2.identity.external.oauth2_provider` | Available |
| `OAuth2ProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.oauth2_provider` | Available |
| `OAuth2TokenResult` | `udibo.oauth2.identity.external.OAuth2TokenResult` | Available |
| `discordProvider` | `udibo.oauth2.identity.external.discord_provider` | Available |
| `DiscordProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.discord_provider` | Available |
| `microsoftProvider` | `udibo.oauth2.identity.external.microsoft_provider` | Available |
| `MicrosoftProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.microsoft_provider` | Available |
| `appleProvider` | `udibo.oauth2.identity.external.apple_provider` | Available |
| `AppleProviderOptions` | keyword arguments of `udibo.oauth2.identity.external.apple_provider` | Available |
| `APPLE_AUDIENCE` | `udibo.oauth2.identity.external.APPLE_AUDIENCE` | Available |
| `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | `udibo.oauth2.identity.external.APPLE_CLIENT_SECRET_MAX_TTL` (a `timedelta`) | Available |
| `AppleClientSecretFactory` | `udibo.oauth2.identity.external.AppleClientSecretFactory` | Available |
| `AppleClientSecretOptions` | keyword arguments of `udibo.oauth2.identity.external.generate_apple_client_secret` | Available |
| `createAppleClientSecretFactory` | `udibo.oauth2.identity.external.create_apple_client_secret_factory` | Available |
| `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | `udibo.oauth2.identity.external.DEFAULT_APPLE_CLIENT_SECRET_TTL` (a `timedelta`) | Available |
| `generateAppleClientSecret` | `udibo.oauth2.identity.external.generate_apple_client_secret` (synchronous) | Available |

## `@udibo/oauth2/identity/mfa`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `buildOtpauthUri` | `udibo.oauth2.identity.mfa.build_otpauth_uri` | Available |
| `decodeTotpSecret` | `udibo.oauth2.identity.mfa.decode_totp_secret` | Available |
| `GeneratedTotpSecret` | `udibo.oauth2.identity.mfa.GeneratedTotpSecret` | Available |
| `generateTotpCode` | `udibo.oauth2.identity.mfa.generate_totp_code` (`at` is a datetime) | Available |
| `GenerateTotpCodeOptions` | keyword arguments of `udibo.oauth2.identity.mfa.generate_totp_code` | Available |
| `generateTotpSecret` | `udibo.oauth2.identity.mfa.generate_totp_secret` | Available |
| `OtpauthUriOptions` | keyword arguments of `udibo.oauth2.identity.mfa.build_otpauth_uri` | Available |
| `TotpAlgorithm` | `udibo.oauth2.identity.mfa.TotpAlgorithm` | Available |
| `TotpVerification` | `udibo.oauth2.identity.mfa.TotpMatch` or `None` | Available |
| `verifyTotpCode` | `udibo.oauth2.identity.mfa.verify_totp_code` | Available |
| `VerifyTotpCodeOptions` | keyword arguments of `udibo.oauth2.identity.mfa.verify_totp_code` | Available |
| `GeneratedRecoveryCodes` | `udibo.oauth2.identity.mfa.GeneratedRecoveryCodes` | Available |
| `generateRecoveryCodes` | `udibo.oauth2.identity.mfa.generate_recovery_codes` | Available |
| `GenerateRecoveryCodesOptions` | keyword arguments of `udibo.oauth2.identity.mfa.generate_recovery_codes` | Available |
| `hashRecoveryCode` | `udibo.oauth2.identity.mfa.hash_recovery_code` | Available |
| `normalizeRecoveryCode` | `udibo.oauth2.identity.mfa.normalize_recovery_code` | Available |
| `RECOVERY_CODE_LENGTH` | `udibo.oauth2.identity.mfa.RECOVERY_CODE_LENGTH` | Available |
| `RecoveryCodeVerification` | `udibo.oauth2.identity.mfa.RecoveryCodeMatch` or `None` | Available |
| `verifyRecoveryCode` | `udibo.oauth2.identity.mfa.verify_recovery_code` | Available |
| `VerifyRecoveryCodeOptions` | arguments of `udibo.oauth2.identity.mfa.verify_recovery_code` | Available |
| `MemoryMfaStore` | `udibo.oauth2.identity.mfa.MemoryMfaStore` | Available |
| `MfaEnrollmentConfirmation` | `udibo.oauth2.identity.mfa.MfaEnrollmentConfirmed` or `None` | Available |
| `MfaEnrollmentStart` | `udibo.oauth2.identity.mfa.MfaEnrollmentStart` | Available |
| `MfaEnrollmentStatus` | `udibo.oauth2.identity.mfa.MfaEnrollmentStatus` | Available |
| `MfaService` | `udibo.oauth2.identity.mfa.MfaService` | Available |
| `MfaServiceOptions` | keyword arguments of `udibo.oauth2.identity.mfa.MfaService` | Available |
| `MfaStore` | `udibo.oauth2.identity.mfa.MfaStore` | Available |
| `MfaTotpOptions` | `udibo.oauth2.identity.mfa.MfaTotpOptions` | Available |
| `MfaTotpRecord` | `udibo.oauth2.identity.mfa.MfaTotpRecord` | Available |
| `MfaVerification` | `udibo.oauth2.identity.mfa.MfaVerification` | Available |
| `MfaVerifyFailureReason` | `udibo.oauth2.identity.mfa.MfaVerifyFailureReason` | Available |
| `MfaVerifyOptions` | the `method` keyword of `udibo.oauth2.identity.mfa.MfaService.verify` | Available |
| `StartEnrollmentOptions` | keyword arguments of `udibo.oauth2.identity.mfa.MfaService.start_enrollment` | Available |

## `@udibo/oauth2/identity/passkeys`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `DEFAULT_PASSKEY_ALGORITHMS` | `udibo.oauth2.identity.passkeys.DEFAULT_PASSKEY_ALGORITHMS` | Available |
| `FinishPasskeyAuthenticationOptions` | keyword arguments of `udibo.oauth2.identity.passkeys.PasskeyService.finish_authentication` | Available |
| `FinishPasskeyRegistrationOptions` | keyword arguments of `udibo.oauth2.identity.passkeys.PasskeyService.finish_registration` | Available |
| `MemoryPasskeyChallengeStore` | `udibo.oauth2.identity.MemoryPasskeyChallengeStore` | Available |
| `MemoryPasskeyStore` | `udibo.oauth2.identity.MemoryPasskeyStore` | Available |
| `Passkey` | `udibo.oauth2.identity.Passkey` | Available |
| `PASSKEY_AMR` | `udibo.oauth2.identity.passkeys.PASSKEY_AMR` | Available |
| `PasskeyAddResult` | `udibo.oauth2.identity.PasskeyAddResult` | Available |
| `PasskeyAlgorithm` | `udibo.oauth2.identity.passkeys.PasskeyAlgorithm` | Available |
| `PasskeyAuthenticationOptions` | `udibo.oauth2.identity.passkeys.PasskeyAuthenticationOptions` | Available |
| `PasskeyAuthenticationResponse` | `udibo.oauth2.identity.passkeys.PasskeyAuthenticationResponse` | Available |
| `PasskeyCeremony` | `udibo.oauth2.identity.passkeys.PasskeyCeremony` | Available |
| `PasskeyChallenge` | `udibo.oauth2.identity.PasskeyChallenge` | Available |
| `PasskeyChallengeStore` | `udibo.oauth2.identity.PasskeyChallengeStore` | Available |
| `PasskeyRegistration` | `udibo.oauth2.identity.passkeys.PasskeyRegistration` (`udibo.oauth2.identity.passkeys.PasskeyRegistered` or `udibo.oauth2.identity.passkeys.PasskeyRegistrationRefused`) | Available |
| `PasskeyRegistrationFailureReason` | `udibo.oauth2.identity.passkeys.PasskeyRegistrationFailureReason` | Available |
| `PasskeyRegistrationOptions` | `udibo.oauth2.identity.passkeys.PasskeyRegistrationOptions` | Available |
| `PasskeyRegistrationResponse` | `udibo.oauth2.identity.passkeys.PasskeyRegistrationResponse` | Available |
| `PasskeyRelyingParty` | `udibo.oauth2.identity.passkeys.PasskeyRelyingParty` | Available |
| `PasskeyService` | `udibo.oauth2.identity.passkeys.PasskeyService` | Available |
| `PasskeyServiceOptions` | keyword arguments of `udibo.oauth2.identity.passkeys.PasskeyService` | Available |
| `PasskeyStore` | `udibo.oauth2.identity.PasskeyStore` | Available |
| `PasskeyUse` | `udibo.oauth2.identity.PasskeyUse` | Available |
| `PasskeyUser` | `udibo.oauth2.identity.passkeys.PasskeyUser` | Available |
| `PasskeyUserVerification` | `udibo.oauth2.identity.passkeys.PasskeyUserVerification` | Available |
| `PasskeyVerification` | `udibo.oauth2.identity.passkeys.PasskeyVerification` (`udibo.oauth2.identity.passkeys.PasskeyVerified` or `udibo.oauth2.identity.passkeys.PasskeyRejected`) | Available |
| `PasskeyVerifyFailureReason` | `udibo.oauth2.identity.passkeys.PasskeyVerifyFailureReason` | Available |
| `StartPasskeyAuthenticationOptions` | keyword arguments of `udibo.oauth2.identity.passkeys.PasskeyService.start_authentication` | Available |
| `StartPasskeyRegistrationOptions` | keyword arguments of `udibo.oauth2.identity.passkeys.PasskeyService.start_registration` | Available |

## `@udibo/oauth2/identity/migration`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `LegacyPasswordVerifier` | `udibo.oauth2.identity.migration.LegacyPasswordVerifier` | Available |
| `PasswordNotCheckedError` | `udibo.oauth2.identity.migration.PasswordNotCheckedError` | Available |
| `findLegacyVerifier` | `udibo.oauth2.identity.migration.find_legacy_verifier` | Available |
| `verifyLegacyPassword` | `udibo.oauth2.identity.migration.verify_legacy_password` | Available |
| `PhcHash` | `udibo.oauth2.identity.migration.PhcHash` | Available |
| `parsePhc` | `udibo.oauth2.identity.migration.parse_phc` | Available |
| `Pbkdf2VerifierOptions` | keyword arguments of `udibo.oauth2.identity.migration.Pbkdf2Verifier` | Available |
| `pbkdf2Verifier` | `udibo.oauth2.identity.migration.Pbkdf2Verifier` | Available |

## `@udibo/oauth2/hono/resource-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `HonoResourceServerConstructor` | keyword arguments of `udibo.oauth2.server.ResourceServer` | Available |
| `HonoResourceServer` | `udibo.oauth2.server.ResourceServer.asgi_middleware`, `udibo.oauth2.fastapi.protect`, `udibo.oauth2.django.protect` and `udibo.oauth2.flask.protect` (with `require` beside each) | Available |
| `HonoResourceServerVariables` | `udibo.oauth2.django.get_context` and `udibo.oauth2.flask.get_context`; under ASGI the scope key `udibo.oauth2.server.ASGI_CONTEXT_KEY` | Available |
| `OAUTH2_CONTEXT_KEY` | `udibo.oauth2.server.ASGI_CONTEXT_KEY` | Available |

## `@udibo/oauth2/hono/authorization-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `HonoAuthenticateUserFn` | `udibo.oauth2.server.AuthenticateUser` (framework state is in `Request.extensions`) | Available |
| `HonoHandleConsentFn` | `udibo.oauth2.server.HandleConsent` | Available |
| `HonoRoutesOptions` | keyword arguments of `udibo.oauth2.server.AuthorizationServer.asgi_app` and `udibo.oauth2.django.authorization_server_urls` (one endpoint: `udibo.oauth2.django.endpoint_view`) | Available |
| `HonoAuthorizeHandlerOptions` | the `authenticate_user` and `handle_consent` arguments of `udibo.oauth2.server.AuthorizationServer.handle_authorize_request` | Available |
| `HonoAuthorizationServerConstructor` | keyword arguments of `udibo.oauth2.server.AuthorizationServer` | Available |
| `HonoAuthorizationServer` | `udibo.oauth2.server.AuthorizationServer` (serve with `asgi_app` or `udibo.oauth2.django.authorization_server_urls`) | Available |

## `@udibo/oauth2/hono/bff`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `BackchannelLogoutSubject` | `udibo.oauth2.bff.BackchannelLogoutSubject` | Available |
| `BffCallbackError` | `udibo.oauth2.bff.BffCallbackError` | Available |
| `HonoBff` | `udibo.oauth2.bff.Bff` (serve with `Bff.handle`, `Bff.asgi`, `udibo.oauth2.django.bff_urls` or `udibo.oauth2.flask.bff_blueprint`) | Available |
| `HonoBffBackchannelOptions` | `udibo.oauth2.bff.BackchannelLogoutOptions` | Available |
| `HonoBffCookieOptions` | `udibo.oauth2.bff.BffCookieOptions` | Available |
| `HonoBffCsrfOptions` | `udibo.oauth2.bff.BffCsrfOptions` | Available |
| `HonoBffOptions` | keyword arguments of `udibo.oauth2.bff.Bff` | Available |
| `HonoBffPaths` | `udibo.oauth2.bff.BffPaths` | Available |
| `HonoBffResourceServer` | `udibo.oauth2.server.ResourceServer` (the `resource_server` keyword of `udibo.oauth2.bff.Bff`; an own issuer passes `AuthorizationServer.resource_server`) | Available |
| `SessionCookieTooLargeError` | `udibo.oauth2.bff.SessionCookieTooLargeError` | Available |
| `AuthRequestCookieOptions` | `udibo.oauth2.bff.CookieOptions` | Available |
| `AuthRequestStorageFactory` | `udibo.oauth2.bff.AuthRequestStorageFactory` | Available |
| `EncryptedCookieAuthRequestStorage` | `udibo.oauth2.bff.EncryptedCookieAuthRequestStorage` | Available |
| `EncryptedCookieAuthRequestStorageOptions` | keyword arguments of `udibo.oauth2.bff.EncryptedCookieAuthRequestStorage` | Available |
| `MemoryAuthRequestStorageFactory` | `udibo.oauth2.bff.MemoryAuthRequestStorageFactory` | Available |
| `DEFAULT_PROXY_FORWARD_HEADERS` | `udibo.oauth2.bff.DEFAULT_PROXY_FORWARD_HEADERS` (a tuple) | Available |
| `HonoBffProxyOptions` | keyword arguments of `udibo.oauth2.bff.Bff.proxy`, which answers a `BffProxy` | Available |
| `BackchannelLogoutStore` | `udibo.oauth2.bff.BackchannelLogoutStore` | Available |
| `BoundedSessionStore` | `udibo.oauth2.bff.BoundedSessionStore` | Available |
| `DEFAULT_SESSION_MAX_AGE_MS` | `udibo.oauth2.bff.DEFAULT_SESSION_MAX_AGE` (a `timedelta`) | Available |
| `EncryptedCookieSessionStore` | `udibo.oauth2.bff.EncryptedCookieSessionStore` | Available |
| `EncryptedCookieSessionStoreOptions` | keyword arguments of `udibo.oauth2.bff.EncryptedCookieSessionStore` | Available |
| `matchesLogout` | `udibo.oauth2.bff.matches_logout` | Available |
| `MemorySessionStore` | `udibo.oauth2.bff.MemorySessionStore` | Available |
| `MemorySessionStoreOptions` | keyword arguments of `udibo.oauth2.bff.MemorySessionStore` | Available |
| `RefreshLease` | `udibo.oauth2.bff.RefreshLease` | Available |
| `RefreshLockStore` | `udibo.oauth2.bff.RefreshLockStore` | Available |
| `restoreSessionData` | `udibo.oauth2.bff.restore_session_data` | Available |
| `SessionData` | `udibo.oauth2.bff.SessionData` | Available |
| `SessionStore` | `udibo.oauth2.bff.SessionStore` | Available |
| `sessionStoreMaxAgeMs` | `udibo.oauth2.bff.session_store_max_age` | Available |
| `StoredSessionData` | `udibo.oauth2.bff.StoredSessionData` | Available |
| `storedSessionData` | `udibo.oauth2.bff.stored_session_data` | Available |
| `supportsBackchannelLogout` | `udibo.oauth2.bff.supports_backchannel_logout` | Available |

## `@udibo/oauth2/hono/bff/testing`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `CreateTestSessionOptions` | keyword arguments of `udibo.oauth2.bff.testing.create_test_session` | Available |
| `createTestSession` | `udibo.oauth2.bff.testing.create_test_session` | Available |
| `CreateAuthenticatedTestSessionOptions` | keyword arguments of `udibo.oauth2.bff.testing.create_authenticated_test_session` | Available |
| `createAuthenticatedTestSession` | `udibo.oauth2.bff.testing.create_authenticated_test_session` | Available |
| `forceTokenExpiry` | `udibo.oauth2.bff.testing.force_token_expiry` | Available |
| `readTestSession` | `udibo.oauth2.bff.testing.read_test_session` | Available |
| `SessionStoreContractOptions` | `SessionStoreContract` hooks and class variables (`make_store`, `make_bounded_store`, `destroy_clears_read`, `wait`) | Available |
| `runSessionStoreContractTests` | `udibo.oauth2.testing.contract.SessionStoreContract` (subclass it as a pytest test class) | Available |

## `@udibo/oauth2/hono/identity`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `HonoIdentityPaths` | `udibo.oauth2.identity.routes.IdentityPaths` | Available |
| `HonoIdentityCsrfOptions` | `udibo.oauth2.identity.routes.IdentityCsrfOptions` | Available |
| `HonoIdentityOptions` | keyword arguments of `udibo.oauth2.identity.routes.IdentityRoutes` | Available |
| `honoIdentityRoutes` | `udibo.oauth2.identity.routes.IdentityRoutes` (serve with `IdentityRoutes.handle`, `IdentityRoutes.asgi`, `udibo.oauth2.django.identity_urls` or `udibo.oauth2.flask.identity_blueprint`) | Available |

## `@udibo/oauth2/hono/log`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `redactedRequestTarget` | `udibo.oauth2.log.redacted_request_target` | Available |
| `requestLogger` | `udibo.oauth2.log.RequestLogger` (ASGI: FastAPI, Starlette, Django) and `udibo.oauth2.log.WsgiRequestLogger` (WSGI: Flask, Django) | Available |

## `@udibo/oauth2/express/bff`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `AuthRequestStorageFactory` | `udibo.oauth2.bff.AuthRequestStorageFactory` | Available |
| `EncryptedCookieAuthRequestStorage` | `udibo.oauth2.bff.EncryptedCookieAuthRequestStorage` | Available |
| `MemoryAuthRequestStorageFactory` | `udibo.oauth2.bff.MemoryAuthRequestStorageFactory` | Available |
| `ExpressBffResourceServer` | `udibo.oauth2.server.ResourceServer` (the `resource_server` keyword of `udibo.oauth2.bff.Bff`; an own issuer passes `AuthorizationServer.resource_server`) | Available |
| `ExpressBffOptions` | keyword arguments of `udibo.oauth2.bff.Bff` | Available |
| `ExpressBff` | `udibo.oauth2.bff.Bff` (serve with `Bff.handle`, `Bff.asgi`, `udibo.oauth2.django.bff_urls` or `udibo.oauth2.flask.bff_blueprint`) | Available |
| `ExpressRequest` | `flask.Request`, converted by `udibo.oauth2.flask.from_flask_request` | Available |
| `ExpressResponse` | `flask.Response`, built by `udibo.oauth2.flask.to_flask_response` | Available |
| `ExpressMiddleware` | `udibo.oauth2.flask.ViewDecorator` (Flask guards are view decorators) | Available |
| `ExpressBffCookieOptions` | `udibo.oauth2.bff.BffCookieOptions` | Available |
| `ExpressBffPaths` | `udibo.oauth2.bff.BffPaths` | Available |
| `ExpressBffCsrfOptions` | `udibo.oauth2.bff.BffCsrfOptions` | Available |
| `ExpressBffBackchannelOptions` | `udibo.oauth2.bff.BackchannelLogoutOptions` | Available |
| `BffCallbackError` | `udibo.oauth2.bff.BffCallbackError` | Available |
| `BackchannelLogoutSubject` | `udibo.oauth2.bff.BackchannelLogoutSubject` | Available |
| `SessionCookieTooLargeError` | `udibo.oauth2.bff.SessionCookieTooLargeError` | Available |
| `AuthRequestCookieOptions` | `udibo.oauth2.bff.CookieOptions` | Available |
| `EncryptedCookieAuthRequestStorageOptions` | keyword arguments of `udibo.oauth2.bff.EncryptedCookieAuthRequestStorage` | Available |
| `DEFAULT_PROXY_FORWARD_HEADERS` | `udibo.oauth2.bff.DEFAULT_PROXY_FORWARD_HEADERS` (a tuple) | Available |
| `ExpressBffProxyOptions` | keyword arguments of `udibo.oauth2.bff.Bff.proxy`, which answers a `BffProxy` | Available |
| `BackchannelLogoutStore` | `udibo.oauth2.bff.BackchannelLogoutStore` | Available |
| `BoundedSessionStore` | `udibo.oauth2.bff.BoundedSessionStore` | Available |
| `DEFAULT_SESSION_MAX_AGE_MS` | `udibo.oauth2.bff.DEFAULT_SESSION_MAX_AGE` (a `timedelta`) | Available |
| `EncryptedCookieSessionStore` | `udibo.oauth2.bff.EncryptedCookieSessionStore` | Available |
| `EncryptedCookieSessionStoreOptions` | keyword arguments of `udibo.oauth2.bff.EncryptedCookieSessionStore` | Available |
| `matchesLogout` | `udibo.oauth2.bff.matches_logout` | Available |
| `MemorySessionStore` | `udibo.oauth2.bff.MemorySessionStore` | Available |
| `MemorySessionStoreOptions` | keyword arguments of `udibo.oauth2.bff.MemorySessionStore` | Available |
| `RefreshLease` | `udibo.oauth2.bff.RefreshLease` | Available |
| `RefreshLockStore` | `udibo.oauth2.bff.RefreshLockStore` | Available |
| `restoreSessionData` | `udibo.oauth2.bff.restore_session_data` | Available |
| `SessionData` | `udibo.oauth2.bff.SessionData` | Available |
| `SessionStore` | `udibo.oauth2.bff.SessionStore` | Available |
| `sessionStoreMaxAgeMs` | `udibo.oauth2.bff.session_store_max_age` | Available |
| `StoredSessionData` | `udibo.oauth2.bff.StoredSessionData` | Available |
| `storedSessionData` | `udibo.oauth2.bff.stored_session_data` | Available |
| `supportsBackchannelLogout` | `udibo.oauth2.bff.supports_backchannel_logout` | Available |

## `@udibo/oauth2/express/resource-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ExpressResourceServerConstructor` | keyword arguments of `udibo.oauth2.server.ResourceServer` | Available |
| `ExpressResourceServer` | `udibo.oauth2.flask.protect` and `udibo.oauth2.flask.require` (WSGI); `udibo.oauth2.django.protect` under Django | Available |
| `ExpressMiddleware` | `udibo.oauth2.flask.ViewDecorator` (Flask guards are view decorators) | Available |
| `ExpressNextFunction` | not needed: a Flask guard calls the view it decorates | Available |
| `ExpressRequest` | `flask.Request`, converted by `udibo.oauth2.flask.from_flask_request` | Available |
| `ExpressResponse` | `flask.Response`, built by `udibo.oauth2.flask.to_flask_response` | Available |
| `OAUTH2_CONTEXT_KEY` | `udibo.oauth2.server.ASGI_CONTEXT_KEY` | Available |

## `@udibo/oauth2/express/authorization-server`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `ExpressAuthenticateUserFn` | `udibo.oauth2.server.AuthenticateUser` (the Flask request is under the `flask.request` key of `Request.extensions`) | Available |
| `ExpressHandleConsentFn` | `udibo.oauth2.server.HandleConsent` | Available |
| `ExpressRoutesOptions` | keyword arguments of `udibo.oauth2.flask.authorization_server_blueprint` | Available |
| `ExpressAuthorizeHandlerOptions` | the `authenticate_user` and `handle_consent` keywords of `udibo.oauth2.flask.endpoint_view` | Available |
| `ExpressAuthorizationServerConstructor` | keyword arguments of `udibo.oauth2.server.AuthorizationServer` | Available |
| `ExpressAuthorizationServer` | `udibo.oauth2.server.AuthorizationServer` (serve with `udibo.oauth2.flask.authorization_server_blueprint` or `udibo.oauth2.flask.endpoint_view`) | Available |
| `ExpressMiddleware` | `udibo.oauth2.flask.ViewDecorator` (Flask guards are view decorators) | Available |
| `ExpressNextFunction` | not needed: a Flask guard calls the view it decorates | Available |
| `ExpressRequest` | `flask.Request`, converted by `udibo.oauth2.flask.from_flask_request` | Available |
| `ExpressResponse` | `flask.Response`, built by `udibo.oauth2.flask.to_flask_response` | Available |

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
| `ManualClock` | `udibo.oauth2.testing.ManualClock` | Available |
| `MemoryAuthorizationCodeService` | `udibo.oauth2.testing.MemoryAuthorizationCodeService` | Available |
| `MemoryAuthorizationCodeServiceOptions` | keyword arguments of `udibo.oauth2.testing.MemoryAuthorizationCodeService` | Available |
| `MemoryClientService` | `udibo.oauth2.testing.MemoryClientService` | Available |
| `MemoryClientServiceOptions` | keyword arguments of `udibo.oauth2.testing.MemoryClientService` | Available |
| `MemoryDeviceAuthorizationService` | `udibo.oauth2.testing.MemoryDeviceAuthorizationService` | Available |
| `MemoryDeviceAuthorizationServiceOptions` | keyword arguments of `udibo.oauth2.testing.MemoryDeviceAuthorizationService` | Available |
| `MemoryTokenStore` | `udibo.oauth2.testing.MemoryTokenStore` | Available |
| `MemoryTokenStoreOptions` | keyword arguments of `udibo.oauth2.testing.MemoryTokenStore` | Available |
| `MemoryUserService` | `udibo.oauth2.testing.MemoryUserService` | Available |
| `MemoryUserServiceOptions` | keyword arguments of `udibo.oauth2.testing.MemoryUserService` | Available |
| `MemoryUserShape` | udibo.oauth2.User already has an optional username, which MemoryUserService requires and indexes. | Not ported |
| `createMemoryAuthorizationServer` | `udibo.oauth2.testing.create_memory_authorization_server` | Available |
| `CreateMemoryAuthorizationServerOptions` | keyword arguments of `udibo.oauth2.testing.create_memory_authorization_server` | Available |
| `MemoryAuthorizationServerClientSeed` | `udibo.oauth2.testing.MemoryAuthorizationServerClientSeed` | Available |
| `MemoryAuthorizationServerGrants` | `udibo.oauth2.testing.MemoryAuthorizationServerGrants` | Available |
| `MemoryAuthorizationServerHarness` | `udibo.oauth2.testing.MemoryAuthorizationServerHarness` | Available |
| `MemoryAuthorizationServerUserSeed` | `udibo.oauth2.testing.MemoryAuthorizationServerUserSeed` | Available |
| `createFakeTenant` | `udibo.oauth2.testing.create_fake_tenant` | Available |
| `FakeTenant` | `udibo.oauth2.testing.FakeTenant` (serve it with `FakeTenant.asgi()`, call `FakeTenant.handle`, or pass `FakeTenant.transport` to a client in place of `fetch`) | Available |
| `FakeTenantClient` | `udibo.oauth2.testing.FakeTenantClient` | Available |
| `FakeTenantGrant` | `udibo.oauth2.testing.FakeTenantGrant` (its resource is a `udibo.oauth2.testing.FakeTenantResource`) | Available |
| `FakeTenantLinkedAccount` | `udibo.oauth2.testing.FakeTenantLinkedAccount` | Available |
| `FakeTenantMachinePermission` | `udibo.oauth2.testing.FakeTenantMachinePermission` | Available |
| `FakeTenantMembership` | `udibo.oauth2.testing.FakeTenantMembership` | Available |
| `FakeTenantOptions` | keyword arguments of `udibo.oauth2.testing.create_fake_tenant` | Available |
| `FakeTenantOrganization` | `udibo.oauth2.testing.FakeTenantOrganization` | Available |
| `FakeTenantOrganizationRole` | `udibo.oauth2.testing.FakeTenantOrganizationRole` | Available |
| `FakeTenantSignIn` | `udibo.oauth2.testing.FakeTenantSignIn` | Available |
| `FakeTenantSubject` | `udibo.oauth2.testing.FakeTenantSubject` | Available |
| `FakeTenantTokenRequest` | `udibo.oauth2.testing.FakeTenantTokenRequest` | Available |
| `FakeTenantUser` | `udibo.oauth2.testing.FakeTenantUser` | Available |
| `TestPasskeyAlgorithm` | `udibo.oauth2.identity.passkeys.PasskeyAlgorithm` | Available |
| `TestPasskeyAuthenticateOptions` | keyword arguments of `udibo.oauth2.testing.TestPasskeyAuthenticator.authenticate` | Available |
| `TestPasskeyAuthenticator` | `udibo.oauth2.testing.TestPasskeyAuthenticator` | Available |
| `TestPasskeyAuthenticatorOptions` | keyword arguments of `udibo.oauth2.testing.TestPasskeyAuthenticator` | Available |
| `TestPasskeyCredential` | `udibo.oauth2.testing.TestPasskeyCredential` | Available |
| `TestPasskeyRegisterOptions` | keyword arguments of `udibo.oauth2.testing.TestPasskeyAuthenticator.register` | Available |

## `@udibo/oauth2/testing/contract`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `runUserServiceContractTests` | subclass `udibo.oauth2.testing.contract.UserServiceContract` as a pytest class | Available |
| `UserServiceContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.UserServiceContract` | Available |
| `ClientServiceContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.ClientServiceContract` | Available |
| `runClientServiceContractTests` | subclass `udibo.oauth2.testing.contract.ClientServiceContract` as a pytest class | Available |
| `ContractTokenStore` | `udibo.oauth2.testing.contract.ContractTokenStore` | Available |
| `runTokenStoreContractTests` | subclass `udibo.oauth2.testing.contract.TokenStoreContract` as a pytest class | Available |
| `TokenStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.TokenStoreContract` | Available |
| `runTokenGeneratorContractTests` | subclass `udibo.oauth2.testing.contract.TokenGeneratorContract` as a pytest class | Available |
| `runTokenPolicyContractTests` | subclass `udibo.oauth2.testing.contract.TokenPolicyContract` as a pytest class | Available |
| `TokenGeneratorContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.TokenGeneratorContract` | Available |
| `TokenPolicyContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.TokenPolicyContract` | Available |
| `runTokenExchangeContractTests` | subclass `udibo.oauth2.testing.contract.TokenExchangeContract` as a pytest class | Available |
| `TokenExchangeContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.TokenExchangeContract` | Available |
| `DpopReplayStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.DpopReplayStoreContract` | Available |
| `DpopTokenStorageContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.DpopTokenStorageContract` | Available |
| `runDpopReplayStoreContractTests` | subclass `udibo.oauth2.testing.contract.DpopReplayStoreContract` as a pytest class | Available |
| `runDpopTokenStorageContractTests` | subclass `udibo.oauth2.testing.contract.DpopTokenStorageContract` as a pytest class | Available |
| `RotationTokenStore` | `udibo.oauth2.testing.contract.ContractTokenStore` | Available |
| `runTokenRotationContractTests` | subclass `udibo.oauth2.testing.contract.TokenRotationContract` as a pytest class | Available |
| `TokenRotationBarriers` | `udibo.oauth2.testing.contract.TokenRotationBarriers` | Available |
| `TokenRotationContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.TokenRotationContract` | Available |
| `TokenRotationContractServices` | `udibo.oauth2.testing.contract.TokenRotationServices` | Available |
| `CodeExchangeBarriers` | `udibo.oauth2.testing.contract.CodeExchangeBarriers` | Available |
| `CodeExchangeContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.CodeExchangeContract` | Available |
| `CodeExchangeContractServices` | `udibo.oauth2.testing.contract.CodeExchangeServices` | Available |
| `runCodeExchangeContractTests` | subclass `udibo.oauth2.testing.contract.CodeExchangeContract` as a pytest class | Available |
| `DeviceCodeExchangeBarriers` | `udibo.oauth2.testing.contract.DeviceCodeExchangeBarriers` | Available |
| `DeviceCodeExchangeContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.DeviceCodeExchangeContract` | Available |
| `DeviceCodeExchangeContractServices` | `udibo.oauth2.testing.contract.DeviceCodeExchangeServices` | Available |
| `runDeviceCodeExchangeContractTests` | subclass `udibo.oauth2.testing.contract.DeviceCodeExchangeContract` as a pytest class | Available |
| `runTokenReaderContractTests` | subclass `udibo.oauth2.testing.contract.TokenReaderContract` as a pytest class | Available |
| `TokenReaderContractFixture` | `udibo.oauth2.testing.contract.TokenReaderFixture` | Available |
| `TokenReaderContractOptions` | methods of `udibo.oauth2.testing.contract.TokenReaderContract` | Available |
| `AuthorizationCodeServiceContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.AuthorizationCodeServiceContract` | Available |
| `runAuthorizationCodeServiceContractTests` | subclass `udibo.oauth2.testing.contract.AuthorizationCodeServiceContract` as a pytest class | Available |
| `DeviceAuthorizationServiceContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.DeviceAuthorizationServiceContract` | Available |
| `runDeviceAuthorizationServiceContractTests` | subclass `udibo.oauth2.testing.contract.DeviceAuthorizationServiceContract` as a pytest class | Available |
| `MfaStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.MfaStoreContract` | Available |
| `runMfaStoreContractTests` | subclass `udibo.oauth2.testing.contract.MfaStoreContract` as a pytest class | Available |
| `PasskeyChallengeStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.PasskeyChallengeStoreContract` | Available |
| `PasskeyStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.PasskeyStoreContract` | Available |
| `runPasskeyChallengeStoreContractTests` | subclass `udibo.oauth2.testing.contract.PasskeyChallengeStoreContract` as a pytest class | Available |
| `runPasskeyStoreContractTests` | subclass `udibo.oauth2.testing.contract.PasskeyStoreContract` as a pytest class | Available |
| `runTokenFlowStoreContractTests` | subclass `udibo.oauth2.testing.contract.TokenFlowStoreContract` as a pytest class | Available |
| `TokenFlowStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.TokenFlowStoreContract` | Available |
| `OtpStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.OtpStoreContract` | Available |
| `runOtpStoreContractTests` | subclass `udibo.oauth2.testing.contract.OtpStoreContract` as a pytest class | Available |
| `RateLimitStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.RateLimitStoreContract` | Available |
| `runRateLimitStoreContractTests` | subclass `udibo.oauth2.testing.contract.RateLimitStoreContract` as a pytest class | Available |
| `LockoutStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.LockoutStoreContract` | Available |
| `runLockoutStoreContractTests` | subclass `udibo.oauth2.testing.contract.LockoutStoreContract` as a pytest class | Available |
| `AuthRequestStorageContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.AuthRequestStorageContract` | Available |
| `runAuthRequestStorageContractTests` | subclass `udibo.oauth2.testing.contract.AuthRequestStorageContract` as a pytest class | Available |
| `DiscoveryCacheContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.DiscoveryCacheContract` | Available |
| `runDiscoveryCacheContractTests` | subclass `udibo.oauth2.testing.contract.DiscoveryCacheContract` as a pytest class | Available |
| `runTenantContractTests` | subclass `udibo.oauth2.testing.contract.TenantContract` as a pytest class | Available |
| `TenantContractClient` | `udibo.oauth2.testing.contract.TenantContractClient` | Available |
| `TenantContractFixture` | `udibo.oauth2.testing.contract.TenantContractFixture` (seeding methods take keyword arguments; `aclose` replaces `cleanup`, and `deregister_permission` raises `NotImplementedError` to skip its case) | Available |
| `TenantContractMachineClientOptions` | keyword arguments of `udibo.oauth2.testing.contract.TenantContractFixture.add_machine_client` | Available |
| `TenantContractMachinePermission` | `udibo.oauth2.testing.contract.TenantContractMachinePermission` | Available |
| `TenantContractOptions` | `make_fixture` of `udibo.oauth2.testing.contract.TenantContract` | Available |
| `TenantContractProfile` | keyword arguments of `udibo.oauth2.testing.contract.TenantContractFixture.add_user` | Available |
| `TenantContractSignInOptions` | the `same_browser` keyword of `udibo.oauth2.testing.contract.TenantContractFixture.sign_in` | Available |
| `TenantContractTokens` | `udibo.oauth2.testing.contract.TenantContractTokens` | Available |
| `IdentityUserContractProfile` | `udibo.oauth2.testing.contract.IdentityUserContractProfile` | Available |
| `IdentityUserStoreContractFixture` | methods and class variables of `udibo.oauth2.testing.contract.IdentityUserStoreContract` | Available |
| `IdentityUserStoreContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.IdentityUserStoreContract` | Available |
| `runIdentityUserStoreContractTests` | subclass `udibo.oauth2.testing.contract.IdentityUserStoreContract` as a pytest class | Available |
| `IdentitySessionContractState` | `udibo.oauth2.testing.contract.IdentitySessionContractState` | Available |
| `ListableSessionServiceContractFixture` | methods and class variables of `udibo.oauth2.testing.contract.ListableSessionServiceContract` | Available |
| `ListableSessionServiceContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.ListableSessionServiceContract` | Available |
| `RevocableSessionServiceContractFixture` | methods and class variables of `udibo.oauth2.testing.contract.RevocableSessionServiceContract` | Available |
| `RevocableSessionServiceContractOptions` | methods and class variables of `udibo.oauth2.testing.contract.RevocableSessionServiceContract` | Available |
| `runListableSessionServiceContractTests` | subclass `udibo.oauth2.testing.contract.ListableSessionServiceContract` as a pytest class | Available |
| `runRevocableSessionServiceContractTests` | subclass `udibo.oauth2.testing.contract.RevocableSessionServiceContract` as a pytest class | Available |

## `@udibo/oauth2/crypto`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `timingSafeEqualString` | `udibo.oauth2.crypto.timing_safe_equal_string` | Available |
| `base64urlEncode` | `udibo.oauth2.crypto.base64url_encode` | Available |
| `base64urlDecode` | `udibo.oauth2.crypto.base64url_decode` | Available |
| `randomToken` | `udibo.oauth2.crypto.random_token` | Available |
| `deriveSealKey` | `udibo.oauth2.crypto.derive_seal_key` | Available |
| `seal` | `udibo.oauth2.crypto.seal` | Available |
| `unseal` | `udibo.oauth2.crypto.unseal` | Available |
| `sealJson` | `udibo.oauth2.crypto.seal_json` | Available |
| `unsealJson` | `udibo.oauth2.crypto.unseal_json` | Available |
| `sha256Hash` | `udibo.oauth2.crypto.sha256_hash` | Available |
| `toArrayBuffer` | Python uses bytes throughout. | Not ported |

## `@udibo/oauth2/clock`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `Clock` | `udibo.oauth2.Clock` | Available |
| `systemClock` | `udibo.oauth2.SYSTEM_CLOCK` | Available |
| `epochSeconds` | `udibo.oauth2.clock.epoch_seconds` | Available |

## `@udibo/oauth2/url`

| TypeScript export | Python API | Status |
| --- | --- | --- |
| `DEFAULT_MAX_RETURN_TO_LENGTH` | `udibo.oauth2.url.DEFAULT_MAX_RETURN_TO_LENGTH` | Available |
| `SafeReturnToOptions` | keyword arguments of `udibo.oauth2.url.safe_return_to` | Available |
| `safeReturnTo` | `udibo.oauth2.url.safe_return_to` | Available |
| `LoginContinuationOptions` | keyword arguments of `udibo.oauth2.url.login_continuation` | Available |
| `loginContinuation` | `udibo.oauth2.url.login_continuation` | Available |
