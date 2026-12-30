# TypeScript to Ruby exports

Regenerate with `node scripts/export-map.ts`. Every reference export needs a Ruby mapping or a platform-specific reason.

| Entry | TypeScript | Ruby |
| --- | --- | --- |
| `@udibo/oauth2/server` | `AccessTokenFormat` | `Udibo::OAuth2::JwtTokenGenerator#generate_access_token` (Registered client and token request keywords) |
| `@udibo/oauth2/server` | `ClientCredentials` | `Udibo::OAuth2::AuthorizationServer::client_credentials` (Client ID, wrapped secret and method) |
| `@udibo/oauth2/server` | `Client` | `Udibo::OAuth2::Token.new` (Application records and token attributes) |
| `@udibo/oauth2/server` | `AuthorizeAuthenticationRequest` | `Udibo::OAuth2::AuthenticationRequest.new` (String-keyed authorization parameters) |
| `@udibo/oauth2/server` | `AuthenticationContext` | `Udibo::OAuth2::AuthenticationRequest#satisfied_by?` (Login record with recorded time and reauthentication flag) |
| `@udibo/oauth2/server` | `AuthenticationRequest` | `Udibo::OAuth2::AuthenticationRequest.new` (String-keyed authorization parameters) |
| `@udibo/oauth2/server` | `ActorClaim` | `Udibo::OAuth2::Token.new` (Application records and token attributes) |
| `@udibo/oauth2/server` | `IntrospectionResponse` | `Udibo::OAuth2::AuthorizationServer#call` (JSON response body) |
| `@udibo/oauth2/server` | `RefreshToken` | `Udibo::OAuth2::RefreshToken` |
| `@udibo/oauth2/server` | `Token` | `Udibo::OAuth2::Token` |
| `@udibo/oauth2/server` | `TokenConfirmation` | `Udibo::OAuth2::Token.new` (Application records and token attributes) |
| `@udibo/oauth2/server` | `TokenResponse` | `Udibo::OAuth2::AuthorizationServer#call` (JSON response body) |
| `@udibo/oauth2/server` | `User` | `Udibo::OAuth2::Token.new` (Application records and token attributes) |
| `@udibo/oauth2/server` | `OAuth2Types` | TypeScript generics |
| `@udibo/oauth2/server` | `Scope` | `Udibo::OAuth2::Scope` |
| `@udibo/oauth2/server` | `ScopeSyntaxError` | `Udibo::OAuth2::Scope.parse` (Raises ArgumentError on invalid syntax) |
| `@udibo/oauth2/server` | `isSecretPlaceholder` | `Udibo::OAuth2::Secret.placeholder?` (Reserved value predicate) |
| `@udibo/oauth2/server` | `Secret` | `Udibo::OAuth2::Secret` |
| `@udibo/oauth2/server` | `SECRET_PLACEHOLDER` | `Udibo::OAuth2::Secret::REDACTED` (Reserved redaction string) |
| `@udibo/oauth2/server` | `SecretInput` | `Udibo::OAuth2::Secret.new` (Explicit string wrapping) |
| `@udibo/oauth2/server` | `Authorization` | `Udibo::OAuth2::Authorization` (Immutable authorization snapshot) |
| `@udibo/oauth2/server` | `authorizationFromClaims` | `Udibo::OAuth2::Authorization.from_claims` (String-keyed verified claims) |
| `@udibo/oauth2/server` | `AuthorizationFailure` | `Udibo::OAuth2::Authorization#unmet` (First missing grant) |
| `@udibo/oauth2/server` | `AuthorizationInit` | `Udibo::OAuth2::Authorization.new` (Grant keywords and active organization) |
| `@udibo/oauth2/server` | `OrganizationContext` | `Udibo::OAuth2::Authorization.new` (Grant keywords and active organization) |
| `@udibo/oauth2/server` | `OrganizationMatch` | `Udibo::OAuth2::Authorization#in_organization?` (Select by ID or slug) |
| `@udibo/oauth2/server` | `OrganizationRequirement` | `Udibo::OAuth2::Authorization#require!` (Non-scope conditions after scope checks) |
| `@udibo/oauth2/server` | `RequireConditions` | `Udibo::OAuth2::Authorization#require!` (Non-scope conditions after scope checks) |
| `@udibo/oauth2/server` | `AccessDeniedError` | `Udibo::OAuth2::Error.new` (code: "access_denied") |
| `@udibo/oauth2/server` | `AccountSelectionRequiredError` | `Udibo::OAuth2::Error.new` (code: "account_selection_required") |
| `@udibo/oauth2/server` | `AuthorizationPendingError` | `Udibo::OAuth2::Error.new` (code: "authorization_pending") |
| `@udibo/oauth2/server` | `ConsentRequiredError` | `Udibo::OAuth2::Error.new` (code: "consent_required") |
| `@udibo/oauth2/server` | `ExpiredTokenError` | `Udibo::OAuth2::Error.new` (code: "expired_token") |
| `@udibo/oauth2/server` | `InsufficientPermissionsError` | `Udibo::OAuth2::Error.new` (code: "insufficient_permissions") |
| `@udibo/oauth2/server` | `InsufficientScopeError` | `Udibo::OAuth2::Error.new` (code: "insufficient_scope") |
| `@udibo/oauth2/server` | `InteractionRequiredError` | `Udibo::OAuth2::Error.new` (code: "interaction_required") |
| `@udibo/oauth2/server` | `InvalidClientError` | `Udibo::OAuth2::Error.new` (code: "invalid_client") |
| `@udibo/oauth2/server` | `InvalidDpopProofError` | `Udibo::OAuth2::Error.new` (code: "invalid_dpop_proof") |
| `@udibo/oauth2/server` | `InvalidGrantError` | `Udibo::OAuth2::Error.new` (code: "invalid_grant") |
| `@udibo/oauth2/server` | `InvalidRequestError` | `Udibo::OAuth2::Error.new` (code: "invalid_request") |
| `@udibo/oauth2/server` | `InvalidScopeError` | `Udibo::OAuth2::Error.new` (code: "invalid_scope") |
| `@udibo/oauth2/server` | `InvalidTokenError` | `Udibo::OAuth2::Error.new` (code: "invalid_token") |
| `@udibo/oauth2/server` | `InvalidTargetError` | `Udibo::OAuth2::Error.new` (code: "invalid_target") |
| `@udibo/oauth2/server` | `isLocalOAuth2Error` | `Udibo::OAuth2::Error#upstream?` (False for local errors) |
| `@udibo/oauth2/server` | `isOAuth2Error` | `Udibo::OAuth2::Error` (Ruby exception class and is_a?) |
| `@udibo/oauth2/server` | `isUpstreamOAuth2Error` | `Udibo::OAuth2::Error#upstream?` (False for local errors) |
| `@udibo/oauth2/server` | `LoginRequiredError` | `Udibo::OAuth2::Error.new` (code: "login_required") |
| `@udibo/oauth2/server` | `OAuth2Error` | `Udibo::OAuth2::Error` |
| `@udibo/oauth2/server` | `RequestNotSupportedError` | `Udibo::OAuth2::Error.new` (code: "request_not_supported") |
| `@udibo/oauth2/server` | `RequestUriNotSupportedError` | `Udibo::OAuth2::Error.new` (code: "request_uri_not_supported") |
| `@udibo/oauth2/server` | `ServerError` | `Udibo::OAuth2::Error.new` (code: "server_error") |
| `@udibo/oauth2/server` | `SlowDownError` | `Udibo::OAuth2::Error.new` (code: "slow_down") |
| `@udibo/oauth2/server` | `TemporarilyUnavailableError` | `Udibo::OAuth2::Error.new` (code: "temporarily_unavailable") |
| `@udibo/oauth2/server` | `toOAuth2Error` | `Udibo::OAuth2::Error.at_boundary` |
| `@udibo/oauth2/server` | `UnauthorizedClientError` | `Udibo::OAuth2::Error.new` (code: "unauthorized_client") |
| `@udibo/oauth2/server` | `UnsupportedGrantTypeError` | `Udibo::OAuth2::Error.new` (code: "unsupported_grant_type") |
| `@udibo/oauth2/server` | `UnsupportedResponseTypeError` | `Udibo::OAuth2::Error.new` (code: "unsupported_response_type") |
| `@udibo/oauth2/server` | `UnsupportedTokenTypeError` | `Udibo::OAuth2::Error.new` (code: "unsupported_token_type") |
| `@udibo/oauth2/server` | `UseDpopNonceError` | `Udibo::OAuth2::Error.new` (code: "use_dpop_nonce") |
| `@udibo/oauth2/server` | `OAuth2ErrorClass` | `Udibo::OAuth2::Error` (Ruby exception class and is_a?) |
| `@udibo/oauth2/server` | `OAuth2ErrorOptions` | `Udibo::OAuth2::Error.new` (Keywords) |
| `@udibo/oauth2/server` | `OAuth2ProblemDetailsExtensions` | `Udibo::OAuth2::Error#code` (OAuth code on the exception) |
| `@udibo/oauth2/server` | `AuthenticationOutcome` | `Udibo::OAuth2::AuthenticationRequest#satisfied_by?` (Login record with recorded time and reauthentication flag) |
| `@udibo/oauth2/server` | `satisfiesAuthenticationRequest` | `Udibo::OAuth2::AuthenticationRequest#satisfied_by?` (Login record with recorded time and reauthentication flag) |
| `@udibo/oauth2/server` | `TokenReader` | `Udibo::OAuth2::TokenReader` |
| `@udibo/oauth2/server` | `DPOP_SIGNING_ALGORITHMS` | `Udibo::OAuth2::Dpop::SIGNING_ALGORITHMS` (Proof algorithms) |
| `@udibo/oauth2/server` | `MemoryDpopReplayStore` | `Udibo::OAuth2::MemoryDpopReplayStore` |
| `@udibo/oauth2/server` | `verifyDpopProof` | `Udibo::OAuth2::DpopVerifier` |
| `@udibo/oauth2/server` | `DpopNonceOptions` | `Udibo::OAuth2::DpopVerifier.new` (Nonce key and replay store) |
| `@udibo/oauth2/server` | `DpopOptions` | `Udibo::OAuth2::DpopVerifier.new` (Nonce key and replay store) |
| `@udibo/oauth2/server` | `DpopProof` | `Udibo::OAuth2::Dpop.proof` (Proof keywords and wrapped compact JWT) |
| `@udibo/oauth2/server` | `DpopProofTarget` | `Udibo::OAuth2::Dpop.target` (HTTP proof URI) |
| `@udibo/oauth2/server` | `DpopReplayStore` | `Udibo::OAuth2::DpopReplayStore` |
| `@udibo/oauth2/server` | `checkRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.check_pattern` |
| `@udibo/oauth2/server` | `isRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.pattern?` |
| `@udibo/oauth2/server` | `matchRedirectUri` | `Udibo::OAuth2::RedirectUri.match` |
| `@udibo/oauth2/server` | `IsPublicSuffix` | `Udibo::OAuth2::PublicSuffix.public_suffix?` (Predicate) |
| `@udibo/oauth2/server` | `RedirectUriPatternRule` | `Udibo::OAuth2::RedirectUri.check_pattern` (Validation result) |
| `@udibo/oauth2/server` | `RedirectUriPatternViolation` | `Udibo::OAuth2::RedirectUri.check_pattern` (Validation result) |
| `@udibo/oauth2/server/authorization` | `EndSessionContext` | `Udibo::OAuth2::AuthorizationServer::end_session_context` (Verified subject and untrusted hint) |
| `@udibo/oauth2/server/authorization` | `EndSessionResult` | `Udibo::OAuth2::AuthorizationServer::end_session_result` (Refusal, ordered headers and fallback) |
| `@udibo/oauth2/server/authorization` | `EndSessionFn` | `Udibo::OAuth2::AuthorizationServer.new` (Keyword configuration and callable services) |
| `@udibo/oauth2/server/authorization` | `UncheckedServices` | TypeScript generics |
| `@udibo/oauth2/server/authorization` | `ServedBy` | TypeScript generics |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerGrants` | `Udibo::OAuth2::AuthorizationServer.new` (Keyword configuration and callable services) |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerServices` | `Udibo::OAuth2::AuthorizationServer.new` (Keyword configuration and callable services) |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerContext` | `Udibo::OAuth2::AuthorizationServer.resolve` (Select a prevalidated server once per request) |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Keyword configuration and callable services) |
| `@udibo/oauth2/server/authorization` | `RotatedOutRevocationEvent` | `Udibo::OAuth2::AuthorizationServer::family_event` (Frozen refresh family result) |
| `@udibo/oauth2/server/authorization` | `AuthorizeAuthenticationRequest` | `Udibo::OAuth2::AuthenticationRequest.new` (String-keyed authorization parameters) |
| `@udibo/oauth2/server/authorization` | `AuthenticateUserFn` | `Udibo::OAuth2::AuthorizationServer.new` (Keyword configuration and callable services) |
| `@udibo/oauth2/server/authorization` | `HandleConsentFn` | `Udibo::OAuth2::AuthorizationServer::consent` (Keyword callable shared across adapters) |
| `@udibo/oauth2/server/authorization` | `ResolvedEndpoints` | `Udibo::OAuth2::AuthorizationServer#endpoints` (Frozen absolute URLs) |
| `@udibo/oauth2/server/authorization` | `EndpointKey` | `Udibo::OAuth2::ENDPOINTS` (Endpoint names, paths and HTTP methods) |
| `@udibo/oauth2/server/authorization` | `BUILT_IN_GRANT_TYPES` | `Udibo::OAuth2::AuthorizationServer::BUILT_IN_GRANT_TYPES` (Discovery order) |
| `@udibo/oauth2/server/authorization` | `isGrantType` | `Udibo::OAuth2::GrantType.valid?` (Visible ASCII) |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_PATHS` | `Udibo::OAuth2::ENDPOINTS` (Endpoint names, paths and HTTP methods) |
| `@udibo/oauth2/server/authorization` | `ENDPOINT_METHODS` | `Udibo::OAuth2::ENDPOINTS` (Endpoint names, paths and HTTP methods) |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerConstructor` | `Udibo::OAuth2::AuthorizationServer.new` (Keyword configuration and callable services) |
| `@udibo/oauth2/server/authorization` | `AuthorizationServer` | `Udibo::OAuth2::AuthorizationServer` |
| `@udibo/oauth2/server/authorization` | `localAuthServerFetch` | `Udibo::OAuth2::AuthorizationServer#local_transport` (Issuer-restricted in-process transport) |
| `@udibo/oauth2/server/authorization` | `AuthenticatedClient` | `Udibo::OAuth2::AuthorizationServer::authenticated_client` (Registered client and effective method) |
| `@udibo/oauth2/server/authorization` | `authenticateRequestClient` | `Udibo::OAuth2::AuthorizationServer#authenticate_client` (Read and authenticate an OAuth form request) |
| `@udibo/oauth2/server/authorization` | `ClientAuthenticationMethod` | `Udibo::OAuth2::DirectClient.new` (Keywords) |
| `@udibo/oauth2/server/authorization` | `acceptScope` | `Udibo::OAuth2::AuthorizationServer#accept_scope` (Policy-filtered scope) |
| `@udibo/oauth2/server/authorization` | `bindingExtensions` | `Udibo::OAuth2::Grant.binding_extensions` (Verified request binding) |
| `@udibo/oauth2/server/authorization` | `capAtFamilyExpiry` | `Udibo::OAuth2::Grant.cap_at_family_expiry` (Cap expiry before signing) |
| `@udibo/oauth2/server/authorization` | `generateToken` | `Udibo::OAuth2::Grant#generate_token` (Issue credentials before a store commit) |
| `@udibo/oauth2/server/authorization` | `GenerateTokenRequest` | `Udibo::OAuth2::Grant#generate_token` (Issue credentials before a store commit) |
| `@udibo/oauth2/server/authorization` | `Grant` | `Udibo::OAuth2::Grant.new` (Clock, refresh eligibility and issuance services) |
| `@udibo/oauth2/server/authorization` | `GrantOptions` | `Udibo::OAuth2::Grant.new` (Clock, refresh eligibility and issuance services) |
| `@udibo/oauth2/server/authorization` | `GrantServiceRequirements` | `Udibo::OAuth2::Grant.service_requirements` (Construction-time method requirements) |
| `@udibo/oauth2/server/authorization` | `grantServiceRequirements` | `Udibo::OAuth2::Grant.service_requirements` (Construction-time method requirements) |
| `@udibo/oauth2/server/authorization` | `GrantServices` | `Udibo::OAuth2::Grant.new` (Clock, refresh eligibility and issuance services) |
| `@udibo/oauth2/server/authorization` | `GrantSettings` | `Udibo::OAuth2::Grant.new` (Clock, refresh eligibility and issuance services) |
| `@udibo/oauth2/server/authorization` | `grantSettings` | `Udibo::OAuth2::Grant.new` (Clock, refresh eligibility and issuance services) |
| `@udibo/oauth2/server/authorization` | `parseScope` | `Udibo::OAuth2::Scope.parse` |
| `@udibo/oauth2/server/authorization` | `saveIssuedToken` | `Udibo::OAuth2::Grant.save_issued_token` (Initial storage only) |
| `@udibo/oauth2/server/authorization` | `TokenRequest` | `Udibo::OAuth2::AuthorizationServer#call` (Request value) |
| `@udibo/oauth2/server/authorization` | `TokenRequestBinding` | `Udibo::OAuth2::Grant.binding_extensions` (Verified request binding) |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrant` | `Udibo::OAuth2::AuthorizationServer.new` (authorization_code slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Server-level grant switches and service keywords) |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeGrantServices` | `Udibo::OAuth2::AuthorizationServer.new` (authorization_code slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `CodeReuseEvent` | `Udibo::OAuth2::AuthorizationServer::code_event` (Client and digest only) |
| `@udibo/oauth2/server/authorization` | `GenerateAuthorizationCodeOptions` | `Udibo::OAuth2::AuthorizationCodeService#generate_code` (Client, user and scope keywords) |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrant` | `Udibo::OAuth2::AuthorizationServer.new` (client_credentials slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Server-level grant switches and service keywords) |
| `@udibo/oauth2/server/authorization` | `ClientCredentialsGrantServices` | `Udibo::OAuth2::AuthorizationServer.new` (client_credentials slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `checkClientTokenSizes` | `Udibo::OAuth2.check_client_token_sizes` (Signed sample sizes by token kind) |
| `@udibo/oauth2/server/authorization` | `CheckClientTokenSizesOptions` | `Udibo::OAuth2.check_client_token_sizes` (Signed sample sizes by token kind) |
| `@udibo/oauth2/server/authorization` | `ClientTokenSizes` | `Udibo::OAuth2.check_client_token_sizes` (Signed sample sizes by token kind) |
| `@udibo/oauth2/server/authorization` | `jwtTokenGenerator` | `Udibo::OAuth2::JwtTokenGenerator.new` (Signing provider, clock and claim keywords) |
| `@udibo/oauth2/server/authorization` | `JwtTokenGeneratorOptions` | `Udibo::OAuth2::JwtTokenGenerator.new` (Signing provider, clock and claim keywords) |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | `Udibo::OAuth2::DEFAULTS` (max_access_token_bytes) |
| `@udibo/oauth2/server/authorization` | `DEFAULT_MAX_ID_TOKEN_BYTES` | `Udibo::OAuth2::DEFAULTS` (max_id_token_bytes) |
| `@udibo/oauth2/server/authorization` | `exportSigningKeyJwk` | `Udibo::OAuth2::SigningKey#private_jwk` (Use public_jwk for public export) |
| `@udibo/oauth2/server/authorization` | `GenerateSigningKeyOptions` | `Udibo::OAuth2::SigningKey.generate` (algorithm keyword) |
| `@udibo/oauth2/server/authorization` | `generateSigningKey` | `Udibo::OAuth2::SigningKey.generate` |
| `@udibo/oauth2/server/authorization` | `importSigningKeyJwk` | `Udibo::OAuth2::SigningKey.new` |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProvider` | `Udibo::OAuth2::RotatingSigningKeyProvider` (Current and previous keys) |
| `@udibo/oauth2/server/authorization` | `RotatingSigningKeyProviderOptions` | `Udibo::OAuth2::RotatingSigningKeyProvider.new` (Keywords) |
| `@udibo/oauth2/server/authorization` | `SIGNING_ALGORITHMS` | `Udibo::OAuth2::SigningKey::ALGORITHMS` (Issuer algorithms) |
| `@udibo/oauth2/server/authorization` | `SigningAlgorithm` | `Udibo::OAuth2::SigningKey.generate` (algorithm keyword) |
| `@udibo/oauth2/server/authorization` | `SigningKey` | `Udibo::OAuth2::SigningKey` |
| `@udibo/oauth2/server/authorization` | `SigningKeyProvider` | `Udibo::OAuth2::StaticSigningKeyProvider` (Signing key provider protocol) |
| `@udibo/oauth2/server/authorization` | `signJwt` | `Udibo::OAuth2::Jwt.sign` |
| `@udibo/oauth2/server/authorization` | `StaticSigningKeyProvider` | `Udibo::OAuth2::StaticSigningKeyProvider` (Signing key provider protocol) |
| `@udibo/oauth2/server/authorization` | `JwtAccessTokenClient` | `Udibo::OAuth2::JwtTokenGenerator#generate_access_token` (Registered client and token request keywords) |
| `@udibo/oauth2/server/authorization` | `TokenSize` | `Udibo::OAuth2.check_client_token_sizes` (Signed sample sizes by token kind) |
| `@udibo/oauth2/server/authorization` | `verifyJwt` | `Udibo::OAuth2::Jwt.verify` |
| `@udibo/oauth2/server/authorization` | `VerifyJwtOptions` | `Udibo::OAuth2::Jwt.verify` (Keywords) |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrant` | `Udibo::OAuth2::AuthorizationServer.new` (refresh_token slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Server-level grant switches and service keywords) |
| `@udibo/oauth2/server/authorization` | `RefreshTokenGrantServices` | `Udibo::OAuth2::AuthorizationServer.new` (refresh_token slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `TokenReuseEvent` | `Udibo::OAuth2::AuthorizationServer::family_event` (Frozen refresh family result) |
| `@udibo/oauth2/server/authorization` | `PasswordGrant` | `Udibo::OAuth2::AuthorizationServer.new` (password slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `PasswordGrantOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Server-level grant switches and service keywords) |
| `@udibo/oauth2/server/authorization` | `PasswordGrantServices` | `Udibo::OAuth2::AuthorizationServer.new` (password slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrant` | `Udibo::OAuth2::AuthorizationServer.new` (device_code slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Server-level grant switches and service keywords) |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationGrantServices` | `Udibo::OAuth2::AuthorizationServer.new` (device_code slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrant` | `Udibo::OAuth2::AuthorizationServer.new` (token_exchange slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `TokenExchangeContext` | `Udibo::OAuth2::AuthorizationServer.new` (token_exchange decision and on_exchange observer) |
| `@udibo/oauth2/server/authorization` | `TokenExchangeEvent` | `Udibo::OAuth2::AuthorizationServer.new` (token_exchange decision and on_exchange observer) |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Server-level grant switches and service keywords) |
| `@udibo/oauth2/server/authorization` | `TokenExchangeGrantServices` | `Udibo::OAuth2::AuthorizationServer.new` (token_exchange slot and server-level services) |
| `@udibo/oauth2/server/authorization` | `AccessTokenExtensions` | `Udibo::OAuth2::JwtTokenGenerator#generate_access_token` (Registered client and token request keywords) |
| `@udibo/oauth2/server/authorization` | `AccessTokenRequest` | `Udibo::OAuth2::JwtTokenGenerator#generate_access_token` (Registered client and token request keywords) |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeTokenStore` | `Udibo::OAuth2::AuthorizationCodeTokenStore` |
| `@udibo/oauth2/server/authorization` | `CodeExchange` | `Udibo::OAuth2::CodeExchange` |
| `@udibo/oauth2/server/authorization` | `defaultTokenPolicy` | `Udibo::OAuth2::TokenPolicy.new` |
| `@udibo/oauth2/server/authorization` | `DefaultTokenPolicyOptions` | `Udibo::OAuth2::TokenPolicy.new` (Keywords) |
| `@udibo/oauth2/server/authorization` | `DeviceCodeTokenStore` | `Udibo::OAuth2::DeviceCodeTokenStore` |
| `@udibo/oauth2/server/authorization` | `opaqueTokenGenerator` | `Udibo::OAuth2::TokenGenerator.new` |
| `@udibo/oauth2/server/authorization` | `RefreshTokenRequest` | `Udibo::OAuth2::TokenGenerator#generate_refresh_token` (Request keywords) |
| `@udibo/oauth2/server/authorization` | `RefreshTokenStore` | `Udibo::OAuth2::RefreshTokenStore` |
| `@udibo/oauth2/server/authorization` | `ResourcePolicy` | `Udibo::OAuth2::AuthorizationServer.new` (resource_policy keyword callback after scope approval) |
| `@udibo/oauth2/server/authorization` | `ResourcePolicyContext` | `Udibo::OAuth2::AuthorizationServer.new` (resource_policy keyword callback after scope approval) |
| `@udibo/oauth2/server/authorization` | `ScopeDecision` | `Udibo::OAuth2::scope_decision` (RBS policy result) |
| `@udibo/oauth2/server/authorization` | `TokenGenerator` | `Udibo::OAuth2::TokenGenerator` |
| `@udibo/oauth2/server/authorization` | `TokenPolicy` | `Udibo::OAuth2::TokenPolicy` |
| `@udibo/oauth2/server/authorization` | `TokenStore` | `Udibo::OAuth2::TokenStore` |
| `@udibo/oauth2/server/authorization` | `TokenTypeHint` | `Udibo::OAuth2::DirectClient#introspect` (Token type hint keyword) |
| `@udibo/oauth2/server/authorization` | `ClientService` | `Udibo::OAuth2::ClientService` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaults` | `Udibo::OAuth2::AuthorizationCodeService` |
| `@udibo/oauth2/server/authorization` | `authorizationCodeServiceDefaults` | `Udibo::OAuth2::AuthorizationCodeService.new` (Clock and lifetime defaults) |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeServiceDefaultsOptions` | `Udibo::OAuth2::AuthorizationCodeService.new` (Clock and lifetime defaults) |
| `@udibo/oauth2/server/authorization` | `AuthorizationCodeService` | `Udibo::OAuth2::AuthorizationCodeService` |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationKey` | `Udibo::OAuth2::DeviceAuthorization#key` (Wrapped decision key) |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationService` | `Udibo::OAuth2::DeviceAuthorizationService` |
| `@udibo/oauth2/server/authorization` | `deviceAuthorizationKey` | `Udibo::OAuth2::DeviceAuthorization#key` (Wrapped decision key) |
| `@udibo/oauth2/server/authorization` | `UserService` | `Udibo::OAuth2::UserService` |
| `@udibo/oauth2/server/authorization` | `AuthorizationCode` | `Udibo::OAuth2::AuthorizationCode` |
| `@udibo/oauth2/server/authorization` | `AuthorizeParameters` | `Udibo::OAuth2::AuthorizationServer#call` (Request value) |
| `@udibo/oauth2/server/authorization` | `AuthenticationRequest` | `Udibo::OAuth2::AuthenticationRequest.new` (String-keyed authorization parameters) |
| `@udibo/oauth2/server/authorization` | `AuthenticationOutcome` | `Udibo::OAuth2::AuthenticationRequest#satisfied_by?` (Login record with recorded time and reauthentication flag) |
| `@udibo/oauth2/server/authorization` | `satisfiesAuthenticationRequest` | `Udibo::OAuth2::AuthenticationRequest#satisfied_by?` (Login record with recorded time and reauthentication flag) |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorization` | `Udibo::OAuth2::DeviceAuthorization` |
| `@udibo/oauth2/server/authorization` | `AuthorizationServerMetadata` | `Udibo::OAuth2::AuthorizationServer#call` (JSON response body) |
| `@udibo/oauth2/server/authorization` | `DeviceAuthorizationResponse` | `Udibo::OAuth2::AuthorizationServer#call` (JSON response body) |
| `@udibo/oauth2/server/authorization` | `ErrorResponse` | `Udibo::OAuth2::AuthorizationServer#call` (JSON response body) |
| `@udibo/oauth2/server/authorization` | `OAuth2ErrorCode` | `Udibo::OAuth2::Error#code` (OAuth code on the exception) |
| `@udibo/oauth2/server/authorization` | `challengeMethods` | `Udibo::OAuth2::Crypto.challenge_method` (String-keyed callable lookup) |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MAX_LENGTH` | `Udibo::OAuth2::Crypto::CODE_VERIFIER_MAX_LENGTH` (PKCE syntax) |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_MIN_LENGTH` | `Udibo::OAuth2::Crypto::CODE_VERIFIER_MIN_LENGTH` (PKCE syntax) |
| `@udibo/oauth2/server/authorization` | `CODE_VERIFIER_PATTERN` | `Udibo::OAuth2::Crypto::CODE_VERIFIER_PATTERN` (PKCE syntax) |
| `@udibo/oauth2/server/authorization` | `generateCodeChallenge` | `Udibo::OAuth2::Crypto.challenge` (S256) |
| `@udibo/oauth2/server/authorization` | `generateCodeVerifier` | `Udibo::OAuth2::Crypto.generate_code_verifier` (Wrapped verifier) |
| `@udibo/oauth2/server/authorization` | `generateState` | `Udibo::OAuth2::Crypto.generate_state` (Random UUID) |
| `@udibo/oauth2/server/authorization` | `getChallengeMethod` | `Udibo::OAuth2::Crypto.challenge_method` (String-keyed callable lookup) |
| `@udibo/oauth2/server/authorization` | `validateCodeChallenge` | `Udibo::OAuth2::Crypto.valid_challenge?` (Syntax check) |
| `@udibo/oauth2/server/authorization` | `validateCodeVerifier` | `Udibo::OAuth2::Crypto.valid_verifier?` |
| `@udibo/oauth2/server/authorization` | `verifyCodeChallenge` | `Udibo::OAuth2::Crypto.verify_challenge?` (S256) |
| `@udibo/oauth2/server/authorization` | `ChallengeMethod` | `Udibo::OAuth2::Crypto.challenge_method` (String-keyed callable lookup) |
| `@udibo/oauth2/server/authorization` | `ChallengeMethods` | `Udibo::OAuth2::Crypto.challenge_method` (String-keyed callable lookup) |
| `@udibo/oauth2/server/authorization` | `encodeBasicAuth` | `Udibo::OAuth2::Basic.encode` |
| `@udibo/oauth2/server/authorization` | `parseBasicAuth` | `Udibo::OAuth2::Basic.parse` |
| `@udibo/oauth2/server/authorization` | `tryParseBasicAuth` | `Udibo::OAuth2::Basic.parse` (Pair or nil) |
| `@udibo/oauth2/server/authorization` | `BasicAuth` | `Udibo::OAuth2::Basic.parse` (Pair or nil) |
| `@udibo/oauth2/server/authorization` | `checkRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.check_pattern` |
| `@udibo/oauth2/server/authorization` | `isRedirectUriPattern` | `Udibo::OAuth2::RedirectUri.pattern?` |
| `@udibo/oauth2/server/authorization` | `matchRedirectUri` | `Udibo::OAuth2::RedirectUri.match` |
| `@udibo/oauth2/server/authorization` | `IsPublicSuffix` | `Udibo::OAuth2::PublicSuffix.public_suffix?` (Predicate) |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternRule` | `Udibo::OAuth2::RedirectUri.check_pattern` (Validation result) |
| `@udibo/oauth2/server/authorization` | `RedirectUriPatternViolation` | `Udibo::OAuth2::RedirectUri.check_pattern` (Validation result) |
| `@udibo/oauth2/server/resource` | `BEARER_TOKEN` | `Udibo::OAuth2::ResourceServer::BEARER_TOKEN` (Authorization field pattern) |
| `@udibo/oauth2/server/resource` | `DPOP_TOKEN` | `Udibo::OAuth2::ResourceServer::DPOP_TOKEN` (Authorization field pattern) |
| `@udibo/oauth2/server/resource` | `ResourceServerServices` | `Udibo::OAuth2::ResourceServer.new` (Keywords) |
| `@udibo/oauth2/server/resource` | `ResourceServerContext` | `Udibo::OAuth2::ResourceServer#authenticate` (Request value) |
| `@udibo/oauth2/server/resource` | `ResourceServerOptions` | `Udibo::OAuth2::ResourceServer.new` (Keywords) |
| `@udibo/oauth2/server/resource` | `AuthenticatedContext` | `Udibo::OAuth2::ResourceServer#protect` (Block argument) |
| `@udibo/oauth2/server/resource` | `ResourceServerConstructor` | `Udibo::OAuth2::ResourceServer.new` (Keywords) |
| `@udibo/oauth2/server/resource` | `ResourceServer` | `Udibo::OAuth2::ResourceServer` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReader` | `Udibo::OAuth2::CombinedTokenReader` |
| `@udibo/oauth2/server/resource` | `CombinedTokenReaderOptions` | `Udibo::OAuth2::CombinedTokenReader.new` (Keywords) |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReader` | `Udibo::OAuth2::IntrospectionTokenReader` |
| `@udibo/oauth2/server/resource` | `IntrospectionTokenReaderOptions` | `Udibo::OAuth2::IntrospectionTokenReader.new` (Keywords) |
| `@udibo/oauth2/server/resource` | `JwksTokenReader` | `Udibo::OAuth2::JwksTokenReader` |
| `@udibo/oauth2/server/resource` | `JwksTokenReaderOptions` | `Udibo::OAuth2::JwksTokenReader.new` (Keywords) |
| `@udibo/oauth2/server/resource` | `JwtAccessTokenClaims` | `Udibo::OAuth2::Token#claims` (String-keyed claims) |
| `@udibo/oauth2/server/public-suffix` | `isPublicSuffix` | `Udibo::OAuth2::PublicSuffix.public_suffix?` |
| `@udibo/oauth2/server/public-suffix` | `publicSuffixListInfo` | `Udibo::OAuth2::PublicSuffix.info` |
| `@udibo/oauth2/client` | `BaseLoginOptions` | `Udibo::OAuth2::DirectClient#authorize` (Authorization keywords and URL) |
| `@udibo/oauth2/client` | `BaseOptions` | `Udibo::OAuth2::DirectClient.new` (Client keywords) |
| `@udibo/oauth2/client` | `LoginRedirect` | `Udibo::OAuth2::DirectClient#authorize` (Authorization keywords and URL) |
| `@udibo/oauth2/client` | `LogoutOptions` | `Udibo::OAuth2::DirectClient#logout` (Registered return URI and wrapped redirect) |
| `@udibo/oauth2/client` | `LogoutRedirect` | `Udibo::OAuth2::DirectClient#logout` (Registered return URI and wrapped redirect) |
| `@udibo/oauth2/client` | `OAuth2Client` | `Udibo::OAuth2::DirectClient` (Shared _OAuth2Client duck type) |
| `@udibo/oauth2/client` | `SessionState` | `Udibo::OAuth2::DirectClient::session_state` (RBS record) |
| `@udibo/oauth2/client` | `SIGNED_OUT` | `Udibo::OAuth2::DirectClient::SIGNED_OUT` (Frozen session snapshot) |
| `@udibo/oauth2/client` | `UserInfoClaims` | `Udibo::OAuth2::DirectClient#user` (Verified string-keyed claims) |
| `@udibo/oauth2/client` | `BffClient` | `Udibo::OAuth2::BffClient` (Same-origin client for one user) |
| `@udibo/oauth2/client` | `BffClientOptions` | `Udibo::OAuth2::BffClient.new` (Origin and route keywords) |
| `@udibo/oauth2/client` | `BffEndpoints` | `Udibo::OAuth2::BffClient.new` (Origin and route keywords) |
| `@udibo/oauth2/client` | `AuthorizationCallbackResult` | `Udibo::OAuth2::DirectClient#callback` (Callback result) |
| `@udibo/oauth2/client` | `AuthorizationRedirect` | `Udibo::OAuth2::DirectClient#authorize` (Keywords and redirect URL) |
| `@udibo/oauth2/client` | `AuthorizedRequest` | `Udibo::OAuth2::DirectClient#request` (Request keywords) |
| `@udibo/oauth2/client` | `AuthorizationServerEndpoints` | `Udibo::OAuth2::DirectClient.new` (Keywords) |
| `@udibo/oauth2/client` | `DeviceAuthorizationOptions` | `Udibo::OAuth2::DirectClient#device_authorize` (Keywords) |
| `@udibo/oauth2/client` | `DirectClient` | `Udibo::OAuth2::DirectClient` |
| `@udibo/oauth2/client` | `DirectClientOptions` | `Udibo::OAuth2::DirectClient.new` (Keywords) |
| `@udibo/oauth2/client` | `ExchangeOptions` | `Udibo::OAuth2::DirectClient#exchange_authorization_code` (Pending storage keyword and configured redirect URI) |
| `@udibo/oauth2/client` | `RefreshExchangeOptions` | `Udibo::OAuth2::DirectClient#exchange_refresh_token` (Previous verified bundle) |
| `@udibo/oauth2/client` | `ExchangeResult` | `Udibo::OAuth2::DirectClient::exchange_result` (RBS record with wrapped credentials) |
| `@udibo/oauth2/client` | `IntrospectionResult` | `Udibo::OAuth2::DirectClient#introspect` (String-keyed response) |
| `@udibo/oauth2/client` | `LoginOptions` | `Udibo::OAuth2::DirectClient#authorize` (Keywords and redirect URL) |
| `@udibo/oauth2/client` | `LogoutTokenSubject` | `Udibo::OAuth2::SessionRecord.matches_logout?` (OP session and subject selectors) |
| `@udibo/oauth2/client` | `PollDeviceTokenOptions` | `Udibo::OAuth2::DirectClient#poll_device_token` (Interval, deadline and delay block) |
| `@udibo/oauth2/client` | `PrivateNetworkRefusedError` | `Udibo::OAuth2::PrivateNetworkRefusedError` |
| `@udibo/oauth2/client` | `VerifyIssuerOptions` | `Udibo::OAuth2::DirectClient#verify_authorization_response_issuer` (Optional trusted browser origin) |
| `@udibo/oauth2/client` | `createDpopProof` | `Udibo::OAuth2::Dpop.proof` (Proof keywords and wrapped compact JWT) |
| `@udibo/oauth2/client` | `DpopKey` | `Udibo::OAuth2::SigningKey` (Dedicated ES256 key) |
| `@udibo/oauth2/client` | `DpopProofClaims` | `Udibo::OAuth2::Dpop.proof` (Proof keywords and wrapped compact JWT) |
| `@udibo/oauth2/client` | `generateDpopKey` | `Udibo::OAuth2::SigningKey.generate` (Dedicated ES256 key) |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | `Udibo::OAuth2::DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` |
| `@udibo/oauth2/client` | `DEFAULT_DISCOVERY_TTL_MS` | `Udibo::OAuth2::DEFAULT_DISCOVERY_TTL_MS` |
| `@udibo/oauth2/client` | `DiscoveryCache` | `Udibo::OAuth2::DiscoveryCache` |
| `@udibo/oauth2/client` | `DiscoveryCacheEntry` | `Udibo::OAuth2::DiscoveryCacheEntry` |
| `@udibo/oauth2/client` | `MemoryDiscoveryCache` | `Udibo::OAuth2::MemoryDiscoveryCache` |
| `@udibo/oauth2/client` | `MemoryDiscoveryCacheOptions` | `Udibo::OAuth2::MemoryDiscoveryCache.new` (Keywords) |
| `@udibo/oauth2/client` | `AuthenticatedEvent` | `Udibo::OAuth2::DirectClient::event` (RBS event union) |
| `@udibo/oauth2/client` | `ErrorEvent` | `Udibo::OAuth2::DirectClient::event` (RBS event union) |
| `@udibo/oauth2/client` | `LoggedOutEvent` | `Udibo::OAuth2::DirectClient::event` (RBS event union) |
| `@udibo/oauth2/client` | `OAuth2ClientEvent` | `Udibo::OAuth2::DirectClient::event` (RBS event union) |
| `@udibo/oauth2/client` | `OAuth2ClientEventListener` | `Udibo::OAuth2::DirectClient#subscribe` (Listener block with unsubscribe callable) |
| `@udibo/oauth2/client` | `TokenRefreshedEvent` | `Udibo::OAuth2::DirectClient::event` (RBS event union) |
| `@udibo/oauth2/client` | `AuthRequestRecord` | `Udibo::OAuth2::MemoryAuthRequestStorage#set` (Storage protocol and pending record) |
| `@udibo/oauth2/client` | `AuthRequestStorage` | `Udibo::OAuth2::MemoryAuthRequestStorage#set` (Storage protocol and pending record) |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorage` | `Udibo::OAuth2::MemoryAuthRequestStorage` |
| `@udibo/oauth2/client` | `MemoryAuthRequestStorageOptions` | `Udibo::OAuth2::MemoryAuthRequestStorage.new` (Keywords) |
| `@udibo/oauth2/client` | `MemoryRefreshTokenStorage` | `Udibo::OAuth2::MemoryRefreshTokenStorage` (Separate refresh storage protocol) |
| `@udibo/oauth2/client` | `MemoryTokenStorage` | `Udibo::OAuth2::MemoryTokenStorage` (Single-session storage protocol) |
| `@udibo/oauth2/client` | `RefreshTokenStorage` | `Udibo::OAuth2::MemoryRefreshTokenStorage` (Separate refresh storage protocol) |
| `@udibo/oauth2/client` | `restoreAuthRequestRecord` | `Udibo::OAuth2::AuthRequestRecord.restore` (Wrap credentials and preserve max_age presence) |
| `@udibo/oauth2/client` | `restoreTokenBundle` | `Udibo::OAuth2::TokenBundle.restore` (Restore wrapped credentials) |
| `@udibo/oauth2/client` | `StoredAuthRequestRecord` | `Udibo::OAuth2::AuthRequestRecord.stored` (Explicit persistence boundary) |
| `@udibo/oauth2/client` | `storedAuthRequestRecord` | `Udibo::OAuth2::AuthRequestRecord.stored` (Explicit persistence boundary) |
| `@udibo/oauth2/client` | `StoredTokenBundle` | `Udibo::OAuth2::TokenBundle#stored` (Explicit persistence boundary) |
| `@udibo/oauth2/client` | `storedTokenBundle` | `Udibo::OAuth2::TokenBundle#stored` (Explicit persistence boundary) |
| `@udibo/oauth2/client` | `TokenBundle` | `Udibo::OAuth2::TokenBundle` (Immutable client credentials) |
| `@udibo/oauth2/client` | `TokenStorage` | `Udibo::OAuth2::MemoryTokenStorage` (Single-session storage protocol) |
| `@udibo/oauth2/client` | `isSecretPlaceholder` | `Udibo::OAuth2::Secret.placeholder?` (Reserved value predicate) |
| `@udibo/oauth2/client` | `Secret` | `Udibo::OAuth2::Secret` |
| `@udibo/oauth2/client` | `SECRET_PLACEHOLDER` | `Udibo::OAuth2::Secret::REDACTED` (Reserved redaction string) |
| `@udibo/oauth2/client` | `SecretInput` | `Udibo::OAuth2::Secret.new` (Explicit string wrapping) |
| `@udibo/oauth2/client` | `checkPermissions` | `Udibo::OAuth2.check_permissions` |
| `@udibo/oauth2/client` | `CheckPermissionsOptions` | `Udibo::OAuth2.check_permissions` (Keywords and answer) |
| `@udibo/oauth2/client` | `CheckPermissionsResult` | `Udibo::OAuth2.check_permissions` (Keywords and answer) |
| `@udibo/oauth2/client` | `CheckResource` | `Udibo::OAuth2.check_permissions` (Keywords and answer) |
| `@udibo/oauth2/client` | `Authorization` | `Udibo::OAuth2::Authorization` (Immutable authorization snapshot) |
| `@udibo/oauth2/client` | `authorizationFromClaims` | `Udibo::OAuth2::Authorization.from_claims` (String-keyed verified claims) |
| `@udibo/oauth2/client` | `OrganizationContext` | `Udibo::OAuth2::Authorization.new` (Grant keywords and active organization) |
| `@udibo/oauth2/client` | `OrganizationMatch` | `Udibo::OAuth2::Authorization#in_organization?` (Select by ID or slug) |
| `@udibo/oauth2/client` | `OrganizationRequirement` | `Udibo::OAuth2::Authorization#require!` (Non-scope conditions after scope checks) |
| `@udibo/oauth2/client` | `isLocalOAuth2Error` | `Udibo::OAuth2::Error#upstream?` (False for local errors) |
| `@udibo/oauth2/client` | `isOAuth2Error` | `Udibo::OAuth2::Error` (Ruby exception class and is_a?) |
| `@udibo/oauth2/client` | `isUpstreamOAuth2Error` | `Udibo::OAuth2::Error#upstream?` (False for local errors) |
| `@udibo/oauth2/client` | `OAuth2Error` | `Udibo::OAuth2::Error` |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorage` | Browser JavaScript |
| `@udibo/oauth2/client` | `IndexedDBRefreshTokenStorageOptions` | Browser JavaScript |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorage` | Browser JavaScript |
| `@udibo/oauth2/client` | `SessionStorageAuthRequestStorageOptions` | Browser JavaScript |
| `@udibo/oauth2/identity` | `DEFAULT_PBKDF2_ITERATIONS` | `Udibo::OAuth2::Identity::DEFAULT_PBKDF2_ITERATIONS` (Identity constant) |
| `@udibo/oauth2/identity` | `generateSalt` | `Udibo::OAuth2::Identity.generate_salt` (Hexadecimal salt) |
| `@udibo/oauth2/identity` | `hashPassword` | `Udibo::OAuth2::Identity::PasswordHasher#create` |
| `@udibo/oauth2/identity` | `LEGACY_PBKDF2_ITERATIONS` | `Udibo::OAuth2::Identity::LEGACY_PBKDF2_ITERATIONS` (Identity constant) |
| `@udibo/oauth2/identity` | `PasswordCredential` | `Udibo::OAuth2::Identity::PasswordCredential` |
| `@udibo/oauth2/identity` | `PasswordHasher` | `Udibo::OAuth2::Identity::PasswordHasher` |
| `@udibo/oauth2/identity` | `PasswordHashParams` | `Udibo::OAuth2::Identity::PasswordHasher.new` (Iteration count) |
| `@udibo/oauth2/identity` | `PasswordIdentityService` | `Udibo::OAuth2::Identity::Service` (Password sign-in and migration) |
| `@udibo/oauth2/identity` | `PasswordIdentityServiceOptions` | `Udibo::OAuth2::Identity::Service.new` (Application services and event callback) |
| `@udibo/oauth2/identity` | `PBKDF2_SHA256` | `Udibo::OAuth2::Identity::PBKDF2_SHA256` (Identity constant) |
| `@udibo/oauth2/identity` | `verifyPassword` | `Udibo::OAuth2::Identity::PasswordHasher#verify?` |
| `@udibo/oauth2/identity` | `classifyIdentifier` | `Udibo::OAuth2::Text.identifier` (Trimmed identifier and kind) |
| `@udibo/oauth2/identity` | `createIdentifierResolver` | `Udibo::OAuth2::Identity.identifier_resolver` (Lookup callbacks) |
| `@udibo/oauth2/identity` | `IdentifierKind` | `Udibo::OAuth2::Text.identifier` (Trimmed identifier and kind) |
| `@udibo/oauth2/identity` | `IdentifierLookups` | `Udibo::OAuth2::Identity.identifier_resolver` (Lookup callbacks) |
| `@udibo/oauth2/identity` | `CreatedToken` | `Udibo::OAuth2::Identity::TokenFlowService#create` (Wrapped credential and expiry) |
| `@udibo/oauth2/identity` | `CreateTokenOptions` | `Udibo::OAuth2::Identity::TokenFlowService#create` (Wrapped credential and expiry) |
| `@udibo/oauth2/identity` | `MemoryTokenFlowStore` | `Udibo::OAuth2::Identity::MemoryTokenFlowStore` |
| `@udibo/oauth2/identity` | `ResolvedToken` | `Udibo::OAuth2::Identity::TokenFlowService#consume` (Subject and associated data) |
| `@udibo/oauth2/identity` | `TokenFlowRecord` | `Udibo::OAuth2::Identity::MemoryTokenFlowStore#save` (Store protocol and record) |
| `@udibo/oauth2/identity` | `TokenFlowService` | `Udibo::OAuth2::Identity::TokenFlowService.new` (Clock and atomic store) |
| `@udibo/oauth2/identity` | `TokenFlowServiceOptions` | `Udibo::OAuth2::Identity::TokenFlowService.new` (Clock and atomic store) |
| `@udibo/oauth2/identity` | `TokenFlowStore` | `Udibo::OAuth2::Identity::MemoryTokenFlowStore#save` (Store protocol and record) |
| `@udibo/oauth2/identity` | `TokenPurpose` | `Udibo::OAuth2::Identity::MemoryTokenFlowStore#save` (Store protocol and record) |
| `@udibo/oauth2/identity` | `TokenStatus` | `Udibo::OAuth2::Identity::TokenFlowService#status` (Non-consuming link inspection) |
| `@udibo/oauth2/identity` | `buildResetUrl` | `Udibo::OAuth2::Identity.reset_url` (Wrapped delivery URL) |
| `@udibo/oauth2/identity` | `buildSignInUrl` | `Udibo::OAuth2::Identity.sign_in_url` (Wrapped delivery URL) |
| `@udibo/oauth2/identity` | `buildTokenUrl` | `Udibo::OAuth2::Identity.token_url` (Wrapped delivery URL) |
| `@udibo/oauth2/identity` | `buildUnlockUrl` | `Udibo::OAuth2::Identity.unlock_url` (Wrapped delivery URL) |
| `@udibo/oauth2/identity` | `buildVerificationUrl` | `Udibo::OAuth2::Identity.verification_url` (Wrapped delivery URL) |
| `@udibo/oauth2/identity` | `CodeDeliveryHook` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `CodeDeliveryMessage` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `DeliveryHook` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `DeliveryHooks` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `DeliveryMessage` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `createSignInLinkBinding` | `Udibo::OAuth2::Identity.create_sign_in_link_binding` (Wrapped nonce and public binding) |
| `@udibo/oauth2/identity` | `SIGN_IN_LINK_BINDING_PARAM` | `Udibo::OAuth2::Identity::SIGN_IN_LINK_BINDING_PARAM` (Identity constant) |
| `@udibo/oauth2/identity` | `SignInLinkBinding` | `Udibo::OAuth2::Identity.create_sign_in_link_binding` (Wrapped nonce and public binding) |
| `@udibo/oauth2/identity` | `verifySignInLinkBinding` | `Udibo::OAuth2::Identity.verify_sign_in_link_binding?` (Browser nonce check) |
| `@udibo/oauth2/identity` | `isRecentlyAuthenticated` | `Udibo::OAuth2::Identity.recently_authenticated?` (Time values and seconds) |
| `@udibo/oauth2/identity` | `ListableSessionService` | `Udibo::OAuth2::Identity::_ListableSessionService` (RBS protocol) |
| `@udibo/oauth2/identity` | `RevocableSessionService` | `Udibo::OAuth2::Identity::_RevocableSessionService` (RBS protocol) |
| `@udibo/oauth2/identity` | `SessionSummary` | `Udibo::OAuth2::Identity::session_summary` (RBS record) |
| `@udibo/oauth2/identity` | `supportsSessionListing` | `Udibo::OAuth2::Identity.supports_session_listing?` (Optional capability) |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkOptions` | `Udibo::OAuth2::Identity::MailService#consume_sign_in_link` (Keywords and result) |
| `@udibo/oauth2/identity` | `ConsumeSignInLinkResult` | `Udibo::OAuth2::Identity::MailService#consume_sign_in_link` (Keywords and result) |
| `@udibo/oauth2/identity` | `IdentityRateLimiters` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `IdentityService` | `Udibo::OAuth2::Identity::MailService` |
| `@udibo/oauth2/identity` | `IdentityServiceOptions` | `Udibo::OAuth2::Identity::MailService.new` (Keywords and delivery callback) |
| `@udibo/oauth2/identity` | `IdentityUser` | `Udibo::OAuth2::Identity::Service#sign_up` (Profile record) |
| `@udibo/oauth2/identity` | `IdentityUserStore` | `Udibo::OAuth2::Identity::Service.new` (Application services and event callback) |
| `@udibo/oauth2/identity` | `ReplaceCredentialBinding` | `Udibo::OAuth2::Identity::Service.new` (Expected imported credential passed to replace_credential as legacy:) |
| `@udibo/oauth2/identity` | `UnlockAccountResult` | `Udibo::OAuth2::Identity::MailService#unlock_account` (Result) |
| `@udibo/oauth2/identity` | `VerifyEmailInput` | `Udibo::OAuth2::Identity::MailService#verify_email` (Arguments and result) |
| `@udibo/oauth2/identity` | `VerifyEmailResult` | `Udibo::OAuth2::Identity::MailService#verify_email` (Arguments and result) |
| `@udibo/oauth2/identity` | `VerifySignInCodeResult` | `Udibo::OAuth2::Identity::MailService#verify_sign_in_code` (Keywords and result) |
| `@udibo/oauth2/identity` | `EmailOtpService` | `Udibo::OAuth2::Identity::EmailOtpService.new` (Clock, store, limits and delivery policy) |
| `@udibo/oauth2/identity` | `EmailOtpServiceOptions` | `Udibo::OAuth2::Identity::EmailOtpService.new` (Clock, store, limits and delivery policy) |
| `@udibo/oauth2/identity` | `MemoryOtpStore` | `Udibo::OAuth2::Identity::MemoryOtpStore` |
| `@udibo/oauth2/identity` | `OtpRecord` | `Udibo::OAuth2::Identity::MemoryOtpStore#create` (Store protocol and record) |
| `@udibo/oauth2/identity` | `OtpStore` | `Udibo::OAuth2::Identity::MemoryOtpStore#create` (Store protocol and record) |
| `@udibo/oauth2/identity` | `RequestedOtp` | `Udibo::OAuth2::Identity::EmailOtpService#request` (Delivery block, id and expiry) |
| `@udibo/oauth2/identity` | `RequestOtpOptions` | `Udibo::OAuth2::Identity::EmailOtpService#request` (Delivery block, id and expiry) |
| `@udibo/oauth2/identity` | `VerifyOtpOptions` | `Udibo::OAuth2::Identity::EmailOtpService#verify` (Code and result status) |
| `@udibo/oauth2/identity` | `VerifyOtpResult` | `Udibo::OAuth2::Identity::EmailOtpService#verify` (Code and result status) |
| `@udibo/oauth2/identity` | `DefaultAccountLockout` | `Udibo::OAuth2::Identity::Lockout` |
| `@udibo/oauth2/identity` | `AccountLockout` | `Udibo::OAuth2::Identity::Lockout` (Lockout service) |
| `@udibo/oauth2/identity` | `AccountLockoutOptions` | `Udibo::OAuth2::Identity::Lockout.new` (Keywords) |
| `@udibo/oauth2/identity` | `LockoutFailureResult` | `Udibo::OAuth2::Identity::Lockout#reserve_attempt` (Count, deadline and lock transition) |
| `@udibo/oauth2/identity` | `LockoutRecord` | `Udibo::OAuth2::Identity::MemoryLockoutStore#get` (Store protocol and record) |
| `@udibo/oauth2/identity` | `LockoutStatus` | `Udibo::OAuth2::Identity::Lockout#status` (Result) |
| `@udibo/oauth2/identity` | `LockoutStore` | `Udibo::OAuth2::Identity::MemoryLockoutStore#get` (Store protocol and record) |
| `@udibo/oauth2/identity` | `MemoryLockoutStore` | `Udibo::OAuth2::Identity::MemoryLockoutStore` |
| `@udibo/oauth2/identity` | `MemoryLockoutStoreOptions` | `Udibo::OAuth2::Identity::MemoryLockoutStore.new` (Keywords) |
| `@udibo/oauth2/identity` | `IdentityEvent` | `Udibo::OAuth2::Identity::Service.new` (Application services and event callback) |
| `@udibo/oauth2/identity` | `IdentityEventHook` | `Udibo::OAuth2::Identity::Service.new` (Application services and event callback) |
| `@udibo/oauth2/identity` | `SignInCodeFailureReason` | `Udibo::OAuth2::Identity::MailService#verify_sign_in_code` (Failure reason in the sign-in event) |
| `@udibo/oauth2/identity` | `SignInFailureReason` | `Udibo::OAuth2::Identity::Service#sign_in` (Reason in the sign_in.failed event) |
| `@udibo/oauth2/identity` | `IdentityError` | `Udibo::OAuth2::Identity::Error` |
| `@udibo/oauth2/identity` | `IdentityErrorCode` | `Udibo::OAuth2::Identity::Error#code` (Error code) |
| `@udibo/oauth2/identity` | `IdentityErrorOptions` | `Udibo::OAuth2::Identity::Error.new` (Exception arguments) |
| `@udibo/oauth2/identity` | `IdentityErrorStatus` | `Udibo::OAuth2::Identity::Error#status` (Status on exception) |
| `@udibo/oauth2/identity` | `identityErrorStatus` | `Udibo::OAuth2::Identity::Error#status` (Status on exception) |
| `@udibo/oauth2/identity` | `isIdentityError` | `Udibo::OAuth2::Identity::Error` (Use is_a?) |
| `@udibo/oauth2/identity` | `MemoryRateLimitStore` | `Udibo::OAuth2::Identity::MemoryRateLimitStore` |
| `@udibo/oauth2/identity` | `DefaultRateLimiter` | `Udibo::OAuth2::Identity::RateLimiter` |
| `@udibo/oauth2/identity` | `RateLimiter` | `Udibo::OAuth2::Identity::RateLimiter` (Limiter protocol) |
| `@udibo/oauth2/identity` | `RateLimiterOptions` | `Udibo::OAuth2::Identity::RateLimiter.new` (Keywords) |
| `@udibo/oauth2/identity` | `RateLimitResult` | `Udibo::OAuth2::Identity::RateLimiter#check` (Result) |
| `@udibo/oauth2/identity` | `RateLimitStore` | `Udibo::OAuth2::Identity::MemoryRateLimitStore` (Store protocol) |
| `@udibo/oauth2/identity` | `CaptchaOutcome` | `Udibo::OAuth2::Identity.verify_captcha` (Provider protocol and result) |
| `@udibo/oauth2/identity` | `CaptchaProvider` | `Udibo::OAuth2::Identity.verify_captcha` (Provider protocol and result) |
| `@udibo/oauth2/identity` | `CaptchaVerifyContext` | `Udibo::OAuth2::Identity.verify_captcha` (Provider protocol and result) |
| `@udibo/oauth2/identity` | `CaptchaVerifyResult` | `Udibo::OAuth2::Identity.verify_captcha` (Provider protocol and result) |
| `@udibo/oauth2/identity` | `verifyCaptcha` | `Udibo::OAuth2::Identity.verify_captcha` (Provider protocol and result) |
| `@udibo/oauth2/identity` | `VerifyCaptchaOptions` | `Udibo::OAuth2::Identity.verify_captcha` (Provider protocol and result) |
| `@udibo/oauth2/identity` | `assertPasswordPolicy` | `Udibo::OAuth2::Identity::PasswordPolicy#check!` (Raises weak_password on refusal) |
| `@udibo/oauth2/identity` | `checkPasswordPolicy` | `Udibo::OAuth2::Identity::PasswordPolicy#check` (Policy result) |
| `@udibo/oauth2/identity` | `PasswordPolicy` | `Udibo::OAuth2::Identity::PasswordPolicy` (New password validators) |
| `@udibo/oauth2/identity` | `PasswordPolicyResult` | `Udibo::OAuth2::Identity::PasswordPolicy#check` (Policy result) |
| `@udibo/oauth2/identity` | `BreachedPasswordOptions` | `Udibo::OAuth2::Identity::BreachedPasswordValidator.new` (Range service adapter) |
| `@udibo/oauth2/identity` | `breachedPasswordValidator` | `Udibo::OAuth2::Identity::BreachedPasswordValidator.new` (Range service adapter) |
| `@udibo/oauth2/identity/external` | `ExternalAuthError` | `Udibo::OAuth2::Identity::ExternalError` |
| `@udibo/oauth2/identity/external` | `ExternalAuthErrorCode` | `Udibo::OAuth2::Identity::ExternalError#code` (Error code) |
| `@udibo/oauth2/identity/external` | `isExternalAuthError` | `Udibo::OAuth2::Identity::ExternalError` (Use is_a?) |
| `@udibo/oauth2/identity/external` | `ExternalAuthorizationUrlInput` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider duck type, authorization endpoint and options) |
| `@udibo/oauth2/identity/external` | `ExternalAuthTransient` | `Udibo::OAuth2::Identity::ExternalAuthFlow#start` (Keywords and pending sign-in) |
| `@udibo/oauth2/identity/external` | `ExternalConnection` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `ExternalConnectionProvider` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `ExternalProfile` | `Udibo::OAuth2::Identity::ExternalAuthFlow#finish` (Keywords and profile) |
| `@udibo/oauth2/identity/external` | `ExternalProfileInput` | `Udibo::OAuth2::Identity::ExternalAuthFlow#finish` (Provider callback keywords with wrapped credentials) |
| `@udibo/oauth2/identity/external` | `ExternalProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider duck type, authorization endpoint and options) |
| `@udibo/oauth2/identity/external` | `ExternalTokens` | Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949)) |
| `@udibo/oauth2/identity/external` | `restoreExternalAuthTransient` | `Udibo::OAuth2::Identity::ExternalAuthFlow#restore_transient` (Validate and wrap the stored attempt) |
| `@udibo/oauth2/identity/external` | `StoredExternalAuthTransient` | `Udibo::OAuth2::Identity::ExternalAuthFlow#stored_transient` (Plain JSON for encrypted storage) |
| `@udibo/oauth2/identity/external` | `storedExternalAuthTransient` | `Udibo::OAuth2::Identity::ExternalAuthFlow#stored_transient` (Plain JSON for encrypted storage) |
| `@udibo/oauth2/identity/external` | `DEFAULT_MAX_TRANSIENT_AGE_MS` | `Udibo::OAuth2::Identity::ExternalAuthFlow::DEFAULT_MAX_TRANSIENT_AGE_MS` (Pending attempt lifetime) |
| `@udibo/oauth2/identity/external` | `ExternalAuthFinishInput` | `Udibo::OAuth2::Identity::ExternalAuthFlow#finish` (Keywords and profile) |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlow` | `Udibo::OAuth2::Identity::ExternalAuthFlow` |
| `@udibo/oauth2/identity/external` | `ExternalAuthFlowOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartInput` | `Udibo::OAuth2::Identity::ExternalAuthFlow#start` (Keywords and pending sign-in) |
| `@udibo/oauth2/identity/external` | `ExternalAuthStartResult` | `Udibo::OAuth2::Identity::ExternalAuthFlow#start` (Keywords and pending sign-in) |
| `@udibo/oauth2/identity/external` | `oidcProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `OidcProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `AzpPolicy` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | `Udibo::OAuth2::DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` |
| `@udibo/oauth2/identity/external` | `DEFAULT_DISCOVERY_TTL_MS` | `Udibo::OAuth2::DEFAULT_DISCOVERY_TTL_MS` |
| `@udibo/oauth2/identity/external` | `DiscoveryCache` | `Udibo::OAuth2::DiscoveryCache` |
| `@udibo/oauth2/identity/external` | `DiscoveryCacheEntry` | `Udibo::OAuth2::DiscoveryCacheEntry` |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCache` | `Udibo::OAuth2::MemoryDiscoveryCache` |
| `@udibo/oauth2/identity/external` | `MemoryDiscoveryCacheOptions` | `Udibo::OAuth2::MemoryDiscoveryCache.new` (Keywords) |
| `@udibo/oauth2/identity/external` | `googleProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `GoogleProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `githubProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `GithubProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapper` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `OAuth2ProfileMapping` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Profile mapper input and return fields) |
| `@udibo/oauth2/identity/external` | `oauth2Provider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `OAuth2ProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `OAuth2TokenResult` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Profile mapper input and return fields) |
| `@udibo/oauth2/identity/external` | `discordProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `DiscordProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `microsoftProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `MicrosoftProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `appleProvider` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` |
| `@udibo/oauth2/identity/external` | `AppleProviderOptions` | `Udibo::OAuth2::Identity::ExternalAuthFlow.new` (Provider configuration) |
| `@udibo/oauth2/identity/external` | `APPLE_AUDIENCE` | `Udibo::OAuth2::Identity::AppleClientSecret::AUDIENCE` (Client assertion audience) |
| `@udibo/oauth2/identity/external` | `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | `Udibo::OAuth2::Identity::AppleClientSecret::MAX_TTL` (Maximum seconds) |
| `@udibo/oauth2/identity/external` | `AppleClientSecretFactory` | `Udibo::OAuth2::Identity::AppleClientSecret.new` (Callable factory options) |
| `@udibo/oauth2/identity/external` | `AppleClientSecretOptions` | `Udibo::OAuth2::Identity::AppleClientSecret.new` (Callable factory options) |
| `@udibo/oauth2/identity/external` | `createAppleClientSecretFactory` | `Udibo::OAuth2::Identity::AppleClientSecret.new` (Callable factory options) |
| `@udibo/oauth2/identity/external` | `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | `Udibo::OAuth2::Identity::AppleClientSecret::DEFAULT_TTL` (Default seconds) |
| `@udibo/oauth2/identity/external` | `generateAppleClientSecret` | `Udibo::OAuth2::Identity::AppleClientSecret#generate` (Wrapped assertion) |
| `@udibo/oauth2/identity/mfa` | `buildOtpauthUri` | `Udibo::OAuth2::Identity::Totp#provision` (Provisioning URI) |
| `@udibo/oauth2/identity/mfa` | `decodeTotpSecret` | `Udibo::OAuth2::Identity::Totp.decode` |
| `@udibo/oauth2/identity/mfa` | `GeneratedTotpSecret` | `Udibo::OAuth2::Identity::Totp.generate` (Wrapped secret) |
| `@udibo/oauth2/identity/mfa` | `generateTotpCode` | `Udibo::OAuth2::Identity::Totp#code` |
| `@udibo/oauth2/identity/mfa` | `GenerateTotpCodeOptions` | `Udibo::OAuth2::Identity::Totp#code` (Time argument) |
| `@udibo/oauth2/identity/mfa` | `generateTotpSecret` | `Udibo::OAuth2::Identity::Totp.generate` |
| `@udibo/oauth2/identity/mfa` | `OtpauthUriOptions` | `Udibo::OAuth2::Identity::Totp#provision` (Provisioning URI) |
| `@udibo/oauth2/identity/mfa` | `TotpAlgorithm` | `Udibo::OAuth2::Identity::Totp.new` (Algorithm and parameters) |
| `@udibo/oauth2/identity/mfa` | `TotpVerification` | `Udibo::OAuth2::Identity::Totp#verify` (Keywords and result) |
| `@udibo/oauth2/identity/mfa` | `verifyTotpCode` | `Udibo::OAuth2::Identity::Totp#verify` |
| `@udibo/oauth2/identity/mfa` | `VerifyTotpCodeOptions` | `Udibo::OAuth2::Identity::Totp#verify` (Keywords and result) |
| `@udibo/oauth2/identity/mfa` | `GeneratedRecoveryCodes` | `Udibo::OAuth2::Identity::RecoveryCodes.generate` (Count and generated codes) |
| `@udibo/oauth2/identity/mfa` | `generateRecoveryCodes` | `Udibo::OAuth2::Identity::RecoveryCodes.generate` |
| `@udibo/oauth2/identity/mfa` | `GenerateRecoveryCodesOptions` | `Udibo::OAuth2::Identity::RecoveryCodes.generate` (Count and generated codes) |
| `@udibo/oauth2/identity/mfa` | `hashRecoveryCode` | `Udibo::OAuth2::Identity::RecoveryCodes.digest` |
| `@udibo/oauth2/identity/mfa` | `normalizeRecoveryCode` | `Udibo::OAuth2::Identity::RecoveryCodes.normalize` |
| `@udibo/oauth2/identity/mfa` | `RECOVERY_CODE_LENGTH` | `Udibo::OAuth2::Identity::RECOVERY_CODE_LENGTH` (Identity constant) |
| `@udibo/oauth2/identity/mfa` | `RecoveryCodeVerification` | `Udibo::OAuth2::Identity::RecoveryCodes.verify` (Arguments and verification result) |
| `@udibo/oauth2/identity/mfa` | `verifyRecoveryCode` | `Udibo::OAuth2::Identity::RecoveryCodes.verify` |
| `@udibo/oauth2/identity/mfa` | `VerifyRecoveryCodeOptions` | `Udibo::OAuth2::Identity::RecoveryCodes.verify` (Arguments and verification result) |
| `@udibo/oauth2/identity/mfa` | `MemoryMfaStore` | `Udibo::OAuth2::Identity::MemoryMfaStore` |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentConfirmation` | `Udibo::OAuth2::Identity::MfaService#confirm_enrollment` (Result) |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStart` | `Udibo::OAuth2::Identity::MfaService#start_enrollment` (Keywords and result) |
| `@udibo/oauth2/identity/mfa` | `MfaEnrollmentStatus` | `Udibo::OAuth2::Identity::MfaService#enrollment_status` (Result) |
| `@udibo/oauth2/identity/mfa` | `MfaService` | `Udibo::OAuth2::Identity::MfaService` |
| `@udibo/oauth2/identity/mfa` | `MfaServiceOptions` | `Udibo::OAuth2::Identity::MfaService.new` (Keywords) |
| `@udibo/oauth2/identity/mfa` | `MfaStore` | `Udibo::OAuth2::Identity::MemoryMfaStore#get` (Store protocol and record) |
| `@udibo/oauth2/identity/mfa` | `MfaTotpOptions` | `Udibo::OAuth2::Identity::Totp.new` (Algorithm and parameters) |
| `@udibo/oauth2/identity/mfa` | `MfaTotpRecord` | `Udibo::OAuth2::Identity::MemoryMfaStore#get` (Store protocol and record) |
| `@udibo/oauth2/identity/mfa` | `MfaVerification` | `Udibo::OAuth2::Identity::MfaService#verify` (Arguments and verification result) |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyFailureReason` | `Udibo::OAuth2::Identity::MfaService#verify` (Arguments and verification result) |
| `@udibo/oauth2/identity/mfa` | `MfaVerifyOptions` | `Udibo::OAuth2::Identity::MfaService#verify` (Arguments and verification result) |
| `@udibo/oauth2/identity/mfa` | `StartEnrollmentOptions` | `Udibo::OAuth2::Identity::MfaService#start_enrollment` (Keywords and result) |
| `@udibo/oauth2/identity/passkeys` | `DEFAULT_PASSKEY_ALGORITHMS` | `Udibo::OAuth2::Identity::DEFAULT_PASSKEY_ALGORITHMS` (Identity constant) |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyAuthenticationOptions` | `Udibo::OAuth2::Identity::PasskeyService#finish_authentication` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `FinishPasskeyRegistrationOptions` | `Udibo::OAuth2::Identity::PasskeyService#finish_registration` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyChallengeStore` | `Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore` |
| `@udibo/oauth2/identity/passkeys` | `MemoryPasskeyStore` | `Udibo::OAuth2::Identity::MemoryPasskeyStore` |
| `@udibo/oauth2/identity/passkeys` | `Passkey` | `Udibo::OAuth2::Identity::MemoryPasskeyStore#add` (Store protocol and credential record) |
| `@udibo/oauth2/identity/passkeys` | `PASSKEY_AMR` | `Udibo::OAuth2::Identity::PASSKEY_AMR` (Identity constant) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAddResult` | `Udibo::OAuth2::Identity::MemoryPasskeyStore#add` (Store protocol and credential record) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAlgorithm` | `Udibo::OAuth2::Identity::PasskeyService.new` (Relying party configuration) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationOptions` | `Udibo::OAuth2::Identity::PasskeyService#start_authentication` (Keywords and browser options) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyAuthenticationResponse` | `Udibo::OAuth2::Identity::PasskeyService#finish_authentication` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyCeremony` | `Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore#put` (Store protocol and challenge) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallenge` | `Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore#put` (Store protocol and challenge) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyChallengeStore` | `Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore#put` (Store protocol and challenge) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistration` | `Udibo::OAuth2::Identity::PasskeyService#finish_registration` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationFailureReason` | `Udibo::OAuth2::Identity::PasskeyService#finish_registration` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationOptions` | `Udibo::OAuth2::Identity::PasskeyService#start_registration` (User keywords and browser options) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRegistrationResponse` | `Udibo::OAuth2::Identity::PasskeyService#finish_registration` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyRelyingParty` | `Udibo::OAuth2::Identity::PasskeyService.new` (Relying party configuration) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyService` | `Udibo::OAuth2::Identity::PasskeyService` |
| `@udibo/oauth2/identity/passkeys` | `PasskeyServiceOptions` | `Udibo::OAuth2::Identity::PasskeyService.new` (Relying party configuration) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyStore` | `Udibo::OAuth2::Identity::MemoryPasskeyStore#add` (Store protocol and credential record) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUse` | `Udibo::OAuth2::Identity::MemoryPasskeyStore#record_use` (Credential update) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUser` | `Udibo::OAuth2::Identity::PasskeyService#start_registration` (User keywords and browser options) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyUserVerification` | `Udibo::OAuth2::Identity::PasskeyService.new` (Relying party configuration) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerification` | `Udibo::OAuth2::Identity::PasskeyService#finish_authentication` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `PasskeyVerifyFailureReason` | `Udibo::OAuth2::Identity::PasskeyService#finish_authentication` (Browser response and result) |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyAuthenticationOptions` | `Udibo::OAuth2::Identity::PasskeyService#start_authentication` (Keywords and browser options) |
| `@udibo/oauth2/identity/passkeys` | `StartPasskeyRegistrationOptions` | `Udibo::OAuth2::Identity::PasskeyService#start_registration` (User keywords and browser options) |
| `@udibo/oauth2/identity/migration` | `LegacyPasswordVerifier` | `Udibo::OAuth2::Identity::LegacyVerifier` |
| `@udibo/oauth2/identity/migration` | `PasswordNotCheckedError` | `Udibo::OAuth2::Identity::PasswordNotChecked` |
| `@udibo/oauth2/identity/migration` | `findLegacyVerifier` | `Udibo::OAuth2::Identity::LegacyVerifier.find` (First verifier recognizing the stored format) |
| `@udibo/oauth2/identity/migration` | `verifyLegacyPassword` | `Udibo::OAuth2::Identity::LegacyVerifier#matches?` (Verifier instance) |
| `@udibo/oauth2/identity/migration` | `PhcHash` | `Udibo::OAuth2::Identity::LegacyVerifier.parse_phc` (Parsed hash) |
| `@udibo/oauth2/identity/migration` | `parsePhc` | `Udibo::OAuth2::Identity::LegacyVerifier.parse_phc` |
| `@udibo/oauth2/identity/migration` | `Pbkdf2VerifierOptions` | `Udibo::OAuth2::Identity::Service.new` (The legacy_verifiers hash key supplies the upgrade event id) |
| `@udibo/oauth2/identity/migration` | `pbkdf2Verifier` | `Udibo::OAuth2::Identity::LegacyVerifier.new` |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerConstructor` | `Udibo::OAuth2::ResourceServer#protect` (Rack request and response via Udibo::OAuth2::Rack, or Rails require_oauth2) |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServer` | `Udibo::OAuth2::ResourceServer#protect` (Rack request and response via Udibo::OAuth2::Rack, or Rails require_oauth2) |
| `@udibo/oauth2/hono/resource-server` | `HonoResourceServerVariables` | Framework-specific JS request plumbing |
| `@udibo/oauth2/hono/resource-server` | `OAUTH2_CONTEXT_KEY` | Framework-specific JS request plumbing |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthenticateUserFn` | `Udibo::OAuth2::AuthorizationServer.new` (Login callable) |
| `@udibo/oauth2/hono/authorization-server` | `HonoHandleConsentFn` | `Udibo::OAuth2::AuthorizationServer::consent` (Keyword callable shared across adapters) |
| `@udibo/oauth2/hono/authorization-server` | `HonoRoutesOptions` | `Udibo::OAuth2::Rails::Routes#mount_oauth2` (Mount keywords) |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizeHandlerOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Login and consent callbacks on the mounted server) |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServerConstructor` | `Udibo::OAuth2::Rack::Endpoint.new` (Mount the same server on Rack or Rails) |
| `@udibo/oauth2/hono/authorization-server` | `HonoAuthorizationServer` | `Udibo::OAuth2::Rack::Endpoint.new` (Mount the same server on Rack or Rails) |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutSubject` | `Udibo::OAuth2::MemorySessionStore#logout` (Subject and session selectors) |
| `@udibo/oauth2/hono/bff` | `BffCallbackError` | `Udibo::OAuth2::Bff.new` (on_callback_error receives the request and a sanitized Error) |
| `@udibo/oauth2/hono/bff` | `HonoBff` | `Udibo::OAuth2::Bff` |
| `@udibo/oauth2/hono/bff` | `HonoBffBackchannelOptions` | `Udibo::OAuth2::Bff.new` (Back-channel logout and CSRF keywords) |
| `@udibo/oauth2/hono/bff` | `HonoBffCookieOptions` | `Udibo::OAuth2::Bff.new` (Rack integration options) |
| `@udibo/oauth2/hono/bff` | `HonoBffCsrfOptions` | `Udibo::OAuth2::Bff.new` (Back-channel logout and CSRF keywords) |
| `@udibo/oauth2/hono/bff` | `HonoBffOptions` | `Udibo::OAuth2::Bff.new` (Rack integration options) |
| `@udibo/oauth2/hono/bff` | `HonoBffPaths` | `Udibo::OAuth2::Bff#paths` (Full local paths mounted directly by Rack) |
| `@udibo/oauth2/hono/bff` | `HonoBffResourceServer` | `Udibo::OAuth2::Bff#protect` (Local ResourceServer or AuthorizationServer) |
| `@udibo/oauth2/hono/bff` | `SessionCookieTooLargeError` | `Udibo::OAuth2::SessionCookieTooLargeError` (Browser storage limit) |
| `@udibo/oauth2/hono/bff` | `AuthRequestCookieOptions` | `Udibo::OAuth2::BrowserCookies#seal_pending` (Pending requests use a separate derived key) |
| `@udibo/oauth2/hono/bff` | `AuthRequestStorageFactory` | `Udibo::OAuth2::MemoryBrowserRequests#call` (Per-request factory for browser-bound pending sign-ins) |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorage` | `Udibo::OAuth2::BrowserCookies#seal_pending` (Pending requests use a separate derived key) |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieAuthRequestStorageOptions` | `Udibo::OAuth2::BrowserCookies#seal_pending` (Pending requests use a separate derived key) |
| `@udibo/oauth2/hono/bff` | `MemoryAuthRequestStorageFactory` | `Udibo::OAuth2::MemoryBrowserRequests.new` (Bounded per BFF and browser) |
| `@udibo/oauth2/hono/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | `Udibo::OAuth2::Bff::DEFAULT_PROXY_FORWARD_HEADERS` (Default inbound header allowlist) |
| `@udibo/oauth2/hono/bff` | `HonoBffProxyOptions` | `Udibo::OAuth2::Bff.new` (Rack integration options) |
| `@udibo/oauth2/hono/bff` | `BackchannelLogoutStore` | `Udibo::OAuth2::MemorySessionStore#logout` (Subject and session selectors) |
| `@udibo/oauth2/hono/bff` | `BoundedSessionStore` | `Udibo::OAuth2::MemorySessionStore#max_age` (Seconds) |
| `@udibo/oauth2/hono/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | `Udibo::OAuth2::DEFAULT_SESSION_MAX_AGE_MS` (Default browser session lifetime) |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStore` | `Udibo::OAuth2::BrowserCookies#create` (Stateless session cookies) |
| `@udibo/oauth2/hono/bff` | `EncryptedCookieSessionStoreOptions` | `Udibo::OAuth2::BrowserCookies#create` (Stateless session cookies) |
| `@udibo/oauth2/hono/bff` | `matchesLogout` | `Udibo::OAuth2::SessionRecord.matches_logout?` (OP session and subject selectors) |
| `@udibo/oauth2/hono/bff` | `MemorySessionStore` | `Udibo::OAuth2::MemorySessionStore` |
| `@udibo/oauth2/hono/bff` | `MemorySessionStoreOptions` | `Udibo::OAuth2::MemorySessionStore.new` (Keywords) |
| `@udibo/oauth2/hono/bff` | `RefreshLease` | `Udibo::OAuth2::MemorySessionStore::Lease` |
| `@udibo/oauth2/hono/bff` | `RefreshLockStore` | `Udibo::OAuth2::MemorySessionStore#with_refresh_lock` (Lease block) |
| `@udibo/oauth2/hono/bff` | `restoreSessionData` | `Udibo::OAuth2::SessionRecord.restore` (Rewrap session credentials) |
| `@udibo/oauth2/hono/bff` | `SessionData` | `Udibo::OAuth2::MemorySessionStore#create` (Storage protocol and session record) |
| `@udibo/oauth2/hono/bff` | `SessionStore` | `Udibo::OAuth2::MemorySessionStore#create` (Storage protocol and session record) |
| `@udibo/oauth2/hono/bff` | `sessionStoreMaxAgeMs` | `Udibo::OAuth2::BrowserCookies#max_age` (Lifetime in seconds on both stores) |
| `@udibo/oauth2/hono/bff` | `StoredSessionData` | `Udibo::OAuth2::SessionRecord.stored` (Plaintext storage boundary) |
| `@udibo/oauth2/hono/bff` | `storedSessionData` | `Udibo::OAuth2::SessionRecord.stored` (Plaintext storage boundary) |
| `@udibo/oauth2/hono/bff` | `supportsBackchannelLogout` | `Udibo::OAuth2::Bff.supports_backchannel_logout?` (Check the session store before enabling logout) |
| `@udibo/oauth2/hono/bff/testing` | `CreateTestSessionOptions` | `Udibo::OAuth2::Testing::BrowserSession#create` (Wrapped Cookie header) |
| `@udibo/oauth2/hono/bff/testing` | `createTestSession` | `Udibo::OAuth2::Testing::BrowserSession#create` (Wrapped Cookie header) |
| `@udibo/oauth2/hono/bff/testing` | `CreateAuthenticatedTestSessionOptions` | `Udibo::OAuth2::Testing::BrowserSession#authenticate` (Issue through the test token store) |
| `@udibo/oauth2/hono/bff/testing` | `createAuthenticatedTestSession` | `Udibo::OAuth2::Testing::BrowserSession#authenticate` (Issue through the test token store) |
| `@udibo/oauth2/hono/bff/testing` | `forceTokenExpiry` | `Udibo::OAuth2::Testing::BrowserSession#expire` (Age the access token in the browser session) |
| `@udibo/oauth2/hono/bff/testing` | `readTestSession` | `Udibo::OAuth2::Testing::BrowserSession#read` (Session fixture snapshot) |
| `@udibo/oauth2/hono/bff/testing` | `SessionStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.session_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/hono/bff/testing` | `runSessionStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.session_store` |
| `@udibo/oauth2/hono/identity` | `HonoIdentityPaths` | `Udibo::OAuth2::Identity::Routes::PATHS` (Full local paths) |
| `@udibo/oauth2/hono/identity` | `HonoIdentityCsrfOptions` | `Udibo::OAuth2::Identity::Routes.new` (Origin guard, callbacks and byte limit) |
| `@udibo/oauth2/hono/identity` | `HonoIdentityOptions` | `Udibo::OAuth2::Identity::Routes.new` (Origin guard, callbacks and byte limit) |
| `@udibo/oauth2/hono/identity` | `honoIdentityRoutes` | `Udibo::OAuth2::Identity::Routes#rack` (Rack 3 browser form adapter) |
| `@udibo/oauth2/hono/log` | `redactedRequestTarget` | `Udibo::OAuth2.redacted_request_target` (Drop query values and fragments) |
| `@udibo/oauth2/hono/log` | `requestLogger` | `Udibo::OAuth2::Rack::RequestLogger.new` (Rack middleware with Logger interface) |
| `@udibo/oauth2/express/bff` | `AuthRequestStorageFactory` | `Udibo::OAuth2::MemoryBrowserRequests#call` (Per-request factory for browser-bound pending sign-ins) |
| `@udibo/oauth2/express/bff` | `EncryptedCookieAuthRequestStorage` | `Udibo::OAuth2::BrowserCookies#seal_pending` (Pending requests use a separate derived key) |
| `@udibo/oauth2/express/bff` | `MemoryAuthRequestStorageFactory` | `Udibo::OAuth2::MemoryBrowserRequests.new` (Bounded per BFF and browser) |
| `@udibo/oauth2/express/bff` | `ExpressBffResourceServer` | `Udibo::OAuth2::Bff#protect` (Local ResourceServer or AuthorizationServer) |
| `@udibo/oauth2/express/bff` | `ExpressBffOptions` | `Udibo::OAuth2::Bff.new` (Rack integration options) |
| `@udibo/oauth2/express/bff` | `ExpressBff` | `Udibo::OAuth2::Bff` |
| `@udibo/oauth2/express/bff` | `ExpressRequest` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/bff` | `ExpressResponse` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/bff` | `ExpressMiddleware` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/bff` | `ExpressBffCookieOptions` | `Udibo::OAuth2::Bff.new` (Rack integration options) |
| `@udibo/oauth2/express/bff` | `ExpressBffPaths` | `Udibo::OAuth2::Bff#paths` (Full local paths mounted directly by Rack) |
| `@udibo/oauth2/express/bff` | `ExpressBffCsrfOptions` | `Udibo::OAuth2::Bff.new` (Back-channel logout and CSRF keywords) |
| `@udibo/oauth2/express/bff` | `ExpressBffBackchannelOptions` | `Udibo::OAuth2::Bff.new` (Back-channel logout and CSRF keywords) |
| `@udibo/oauth2/express/bff` | `BffCallbackError` | `Udibo::OAuth2::Bff.new` (on_callback_error receives the request and a sanitized Error) |
| `@udibo/oauth2/express/bff` | `BackchannelLogoutSubject` | `Udibo::OAuth2::MemorySessionStore#logout` (Subject and session selectors) |
| `@udibo/oauth2/express/bff` | `SessionCookieTooLargeError` | `Udibo::OAuth2::SessionCookieTooLargeError` (Browser storage limit) |
| `@udibo/oauth2/express/bff` | `AuthRequestCookieOptions` | `Udibo::OAuth2::BrowserCookies#seal_pending` (Pending requests use a separate derived key) |
| `@udibo/oauth2/express/bff` | `EncryptedCookieAuthRequestStorageOptions` | `Udibo::OAuth2::BrowserCookies#seal_pending` (Pending requests use a separate derived key) |
| `@udibo/oauth2/express/bff` | `DEFAULT_PROXY_FORWARD_HEADERS` | `Udibo::OAuth2::Bff::DEFAULT_PROXY_FORWARD_HEADERS` (Default inbound header allowlist) |
| `@udibo/oauth2/express/bff` | `ExpressBffProxyOptions` | `Udibo::OAuth2::Bff.new` (Rack integration options) |
| `@udibo/oauth2/express/bff` | `BackchannelLogoutStore` | `Udibo::OAuth2::MemorySessionStore#logout` (Subject and session selectors) |
| `@udibo/oauth2/express/bff` | `BoundedSessionStore` | `Udibo::OAuth2::MemorySessionStore#max_age` (Seconds) |
| `@udibo/oauth2/express/bff` | `DEFAULT_SESSION_MAX_AGE_MS` | `Udibo::OAuth2::DEFAULT_SESSION_MAX_AGE_MS` (Default browser session lifetime) |
| `@udibo/oauth2/express/bff` | `EncryptedCookieSessionStore` | `Udibo::OAuth2::BrowserCookies#create` (Stateless session cookies) |
| `@udibo/oauth2/express/bff` | `EncryptedCookieSessionStoreOptions` | `Udibo::OAuth2::BrowserCookies#create` (Stateless session cookies) |
| `@udibo/oauth2/express/bff` | `matchesLogout` | `Udibo::OAuth2::SessionRecord.matches_logout?` (OP session and subject selectors) |
| `@udibo/oauth2/express/bff` | `MemorySessionStore` | `Udibo::OAuth2::MemorySessionStore` |
| `@udibo/oauth2/express/bff` | `MemorySessionStoreOptions` | `Udibo::OAuth2::MemorySessionStore.new` (Keywords) |
| `@udibo/oauth2/express/bff` | `RefreshLease` | `Udibo::OAuth2::MemorySessionStore::Lease` |
| `@udibo/oauth2/express/bff` | `RefreshLockStore` | `Udibo::OAuth2::MemorySessionStore#with_refresh_lock` (Lease block) |
| `@udibo/oauth2/express/bff` | `restoreSessionData` | `Udibo::OAuth2::SessionRecord.restore` (Rewrap session credentials) |
| `@udibo/oauth2/express/bff` | `SessionData` | `Udibo::OAuth2::MemorySessionStore#create` (Storage protocol and session record) |
| `@udibo/oauth2/express/bff` | `SessionStore` | `Udibo::OAuth2::MemorySessionStore#create` (Storage protocol and session record) |
| `@udibo/oauth2/express/bff` | `sessionStoreMaxAgeMs` | `Udibo::OAuth2::BrowserCookies#max_age` (Lifetime in seconds on both stores) |
| `@udibo/oauth2/express/bff` | `StoredSessionData` | `Udibo::OAuth2::SessionRecord.stored` (Plaintext storage boundary) |
| `@udibo/oauth2/express/bff` | `storedSessionData` | `Udibo::OAuth2::SessionRecord.stored` (Plaintext storage boundary) |
| `@udibo/oauth2/express/bff` | `supportsBackchannelLogout` | `Udibo::OAuth2::Bff.supports_backchannel_logout?` (Check the session store before enabling logout) |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServerConstructor` | `Udibo::OAuth2::ResourceServer#protect` (Rack request and response via Udibo::OAuth2::Rack, or Rails require_oauth2) |
| `@udibo/oauth2/express/resource-server` | `ExpressResourceServer` | `Udibo::OAuth2::ResourceServer#protect` (Rack request and response via Udibo::OAuth2::Rack, or Rails require_oauth2) |
| `@udibo/oauth2/express/resource-server` | `ExpressMiddleware` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/resource-server` | `ExpressNextFunction` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/resource-server` | `ExpressRequest` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/resource-server` | `ExpressResponse` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/resource-server` | `OAUTH2_CONTEXT_KEY` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthenticateUserFn` | `Udibo::OAuth2::AuthorizationServer.new` (Login callable) |
| `@udibo/oauth2/express/authorization-server` | `ExpressHandleConsentFn` | `Udibo::OAuth2::AuthorizationServer::consent` (Keyword callable shared across adapters) |
| `@udibo/oauth2/express/authorization-server` | `ExpressRoutesOptions` | `Udibo::OAuth2::Rails::Routes#mount_oauth2` (Mount keywords) |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizeHandlerOptions` | `Udibo::OAuth2::AuthorizationServer.new` (Login and consent callbacks on the mounted server) |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServerConstructor` | `Udibo::OAuth2::Rack::Endpoint.new` (Mount the same server on Rack or Rails) |
| `@udibo/oauth2/express/authorization-server` | `ExpressAuthorizationServer` | `Udibo::OAuth2::Rack::Endpoint.new` (Mount the same server on Rack or Rails) |
| `@udibo/oauth2/express/authorization-server` | `ExpressMiddleware` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/authorization-server` | `ExpressNextFunction` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/authorization-server` | `ExpressRequest` | Framework-specific JS request plumbing |
| `@udibo/oauth2/express/authorization-server` | `ExpressResponse` | Framework-specific JS request plumbing |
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
| `@udibo/oauth2/testing` | `MemoryAuthorizationCodeServiceOptions` | `Udibo::OAuth2::Testing::MemoryAuthorizationCodeService.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `MemoryClientService` | `Udibo::OAuth2::Testing::MemoryClientService` |
| `@udibo/oauth2/testing` | `MemoryClientServiceOptions` | `Udibo::OAuth2::Testing::MemoryClientService.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationService` | `Udibo::OAuth2::Testing::MemoryDeviceAuthorizationService` |
| `@udibo/oauth2/testing` | `MemoryDeviceAuthorizationServiceOptions` | `Udibo::OAuth2::Testing::MemoryDeviceAuthorizationService.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `MemoryTokenStore` | `Udibo::OAuth2::Testing::MemoryTokenStore` |
| `@udibo/oauth2/testing` | `MemoryTokenStoreOptions` | `Udibo::OAuth2::Testing::MemoryTokenStore.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `MemoryUserService` | `Udibo::OAuth2::Testing::MemoryUserService` |
| `@udibo/oauth2/testing` | `MemoryUserServiceOptions` | `Udibo::OAuth2::Testing::MemoryUserService.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `MemoryUserShape` | `Udibo::OAuth2::_User` (RBS protocol) |
| `@udibo/oauth2/testing` | `createMemoryAuthorizationServer` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer.new` |
| `@udibo/oauth2/testing` | `CreateMemoryAuthorizationServerOptions` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer.new` (Fixture keywords and seed records) |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerClientSeed` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer.new` (Fixture keywords and seed records) |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerGrants` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer.new` (Fixture keywords and seed records) |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerHarness` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer` |
| `@udibo/oauth2/testing` | `MemoryAuthorizationServerUserSeed` | `Udibo::OAuth2::Testing::MemoryAuthorizationServer.new` (Fixture keywords and seed records) |
| `@udibo/oauth2/testing` | `createFakeTenant` | `Udibo::OAuth2::Testing::FakeTenant.new` |
| `@udibo/oauth2/testing` | `FakeTenant` | `Udibo::OAuth2::Testing::FakeTenant` |
| `@udibo/oauth2/testing` | `FakeTenantClient` | `Udibo::OAuth2::Testing::FakeTenant#add_client` (Client keywords) |
| `@udibo/oauth2/testing` | `FakeTenantGrant` | `Udibo::OAuth2::Testing::FakeTenant#grant` (Grant and subject keywords) |
| `@udibo/oauth2/testing` | `FakeTenantLinkedAccount` | `Udibo::OAuth2::Testing::FakeTenant#link_account` (Account arguments) |
| `@udibo/oauth2/testing` | `FakeTenantMachinePermission` | `Udibo::OAuth2::Testing::FakeTenant#add_machine_client` (Permission strings) |
| `@udibo/oauth2/testing` | `FakeTenantMembership` | `Udibo::OAuth2::Testing::FakeTenant#add_member` (Membership arguments) |
| `@udibo/oauth2/testing` | `FakeTenantOptions` | `Udibo::OAuth2::Testing::FakeTenant.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `FakeTenantOrganization` | `Udibo::OAuth2::Testing::FakeTenant#add_organization` (Organization keywords) |
| `@udibo/oauth2/testing` | `FakeTenantOrganizationRole` | `Udibo::OAuth2::Testing::FakeTenant#define_role` (Role keywords) |
| `@udibo/oauth2/testing` | `FakeTenantSignIn` | `Udibo::OAuth2::Testing::FakeTenant#sign_in_as` (Sign-in arguments) |
| `@udibo/oauth2/testing` | `FakeTenantSubject` | `Udibo::OAuth2::Testing::FakeTenant#grant` (Grant and subject keywords) |
| `@udibo/oauth2/testing` | `FakeTenantTokenRequest` | `Udibo::OAuth2::Testing::FakeTenant#issue_access_token` (Registered client, account, organization and scope keywords) |
| `@udibo/oauth2/testing` | `FakeTenantUser` | `Udibo::OAuth2::Testing::FakeTenant#add_user` (User keywords) |
| `@udibo/oauth2/testing` | `TestPasskeyAlgorithm` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator#register` (Credential configuration) |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticateOptions` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator#authenticate` (Assertion configuration) |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticator` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator` |
| `@udibo/oauth2/testing` | `TestPasskeyAuthenticatorOptions` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator.new` (Fixture configuration) |
| `@udibo/oauth2/testing` | `TestPasskeyCredential` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator#credentials` (Credential record) |
| `@udibo/oauth2/testing` | `TestPasskeyRegisterOptions` | `Udibo::OAuth2::Testing::TestPasskeyAuthenticator#register` (Credential configuration) |
| `@udibo/oauth2/testing/contract` | `runUserServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.user_service` |
| `@udibo/oauth2/testing/contract` | `UserServiceContractOptions` | `Udibo::OAuth2::Testing::Contracts.user_service` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `ClientServiceContractOptions` | `Udibo::OAuth2::Testing::Contracts.client_service` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runClientServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.client_service` |
| `@udibo/oauth2/testing/contract` | `ContractTokenStore` | `Udibo::OAuth2::Testing::Contracts::_FullStore` (RBS fixture protocol) |
| `@udibo/oauth2/testing/contract` | `runTokenStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.token_store` |
| `@udibo/oauth2/testing/contract` | `TokenStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runTokenGeneratorContractTests` | `Udibo::OAuth2::Testing::Contracts.token_generator` |
| `@udibo/oauth2/testing/contract` | `runTokenPolicyContractTests` | `Udibo::OAuth2::Testing::Contracts.token_policy` |
| `@udibo/oauth2/testing/contract` | `TokenGeneratorContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_generator` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `TokenPolicyContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_policy` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runTokenExchangeContractTests` | `Udibo::OAuth2::Testing::Contracts.token_exchange` |
| `@udibo/oauth2/testing/contract` | `TokenExchangeContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_exchange` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `DpopReplayStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.dpop_replay_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `DpopTokenStorageContractOptions` | `Udibo::OAuth2::Testing::Contracts.dpop_token_storage` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runDpopReplayStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.dpop_replay_store` |
| `@udibo/oauth2/testing/contract` | `runDpopTokenStorageContractTests` | `Udibo::OAuth2::Testing::Contracts.dpop_token_storage` |
| `@udibo/oauth2/testing/contract` | `RotationTokenStore` | `Udibo::OAuth2::Testing::Contracts::_FullStore` (RBS fixture protocol) |
| `@udibo/oauth2/testing/contract` | `runTokenRotationContractTests` | `Udibo::OAuth2::Testing::Contracts.token_rotation` |
| `@udibo/oauth2/testing/contract` | `TokenRotationBarriers` | `Udibo::OAuth2::Testing::Contracts.transactions` (Before and claimed hook with operation symbol) |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_rotation` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `TokenRotationContractServices` | `Udibo::OAuth2::Testing::Contracts.token_rotation` (Clock-aware factory block) |
| `@udibo/oauth2/testing/contract` | `CodeExchangeBarriers` | `Udibo::OAuth2::Testing::Contracts.transactions` (Before and claimed hook with operation symbol) |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractOptions` | `Udibo::OAuth2::Testing::Contracts.code_exchange` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `CodeExchangeContractServices` | `Udibo::OAuth2::Testing::Contracts::exchange_services` (RBS fixture tuple) |
| `@udibo/oauth2/testing/contract` | `runCodeExchangeContractTests` | `Udibo::OAuth2::Testing::Contracts.code_exchange` |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeBarriers` | `Udibo::OAuth2::Testing::Contracts.transactions` (Before and claimed hook with operation symbol) |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractOptions` | `Udibo::OAuth2::Testing::Contracts.device_code_exchange` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `DeviceCodeExchangeContractServices` | `Udibo::OAuth2::Testing::Contracts::exchange_services` (RBS fixture tuple) |
| `@udibo/oauth2/testing/contract` | `runDeviceCodeExchangeContractTests` | `Udibo::OAuth2::Testing::Contracts.device_code_exchange` |
| `@udibo/oauth2/testing/contract` | `runTokenReaderContractTests` | `Udibo::OAuth2::Testing::Contracts.token_reader` |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractFixture` | `Udibo::OAuth2::Testing::Contracts.token_reader` (Clock-aware factory block) |
| `@udibo/oauth2/testing/contract` | `TokenReaderContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_reader` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `AuthorizationCodeServiceContractOptions` | `Udibo::OAuth2::Testing::Contracts.authorization_code_service` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runAuthorizationCodeServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.authorization_code_service` |
| `@udibo/oauth2/testing/contract` | `DeviceAuthorizationServiceContractOptions` | `Udibo::OAuth2::Testing::Contracts.device_authorization_service` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runDeviceAuthorizationServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.device_authorization_service` |
| `@udibo/oauth2/testing/contract` | `MfaStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.mfa_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runMfaStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.mfa_store` |
| `@udibo/oauth2/testing/contract` | `PasskeyChallengeStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.passkey_challenge_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `PasskeyStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.passkey_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runPasskeyChallengeStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.passkey_challenge_store` |
| `@udibo/oauth2/testing/contract` | `runPasskeyStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.passkey_store` |
| `@udibo/oauth2/testing/contract` | `runTokenFlowStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.token_flow_store` |
| `@udibo/oauth2/testing/contract` | `TokenFlowStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.token_flow_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `OtpStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.otp_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runOtpStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.otp_store` |
| `@udibo/oauth2/testing/contract` | `RateLimitStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.rate_limit_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runRateLimitStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.rate_limit_store` |
| `@udibo/oauth2/testing/contract` | `LockoutStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.lockout_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runLockoutStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.lockout_store` |
| `@udibo/oauth2/testing/contract` | `AuthRequestStorageContractOptions` | `Udibo::OAuth2::Testing::Contracts.auth_request_storage` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runAuthRequestStorageContractTests` | `Udibo::OAuth2::Testing::Contracts.auth_request_storage` |
| `@udibo/oauth2/testing/contract` | `DiscoveryCacheContractOptions` | `Udibo::OAuth2::Testing::Contracts.discovery_cache` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runDiscoveryCacheContractTests` | `Udibo::OAuth2::Testing::Contracts.discovery_cache` |
| `@udibo/oauth2/testing/contract` | `runTenantContractTests` | `Udibo::OAuth2::Testing::Contracts.tenant` (One shared suite with an issuer factory) |
| `@udibo/oauth2/testing/contract` | `TenantContractClient` | `Udibo::OAuth2::Testing::FakeTenant#add_client` (Registered by the contract fixture) |
| `@udibo/oauth2/testing/contract` | `TenantContractFixture` | `Udibo::OAuth2::Testing::Contracts.tenant` (One shared suite with an issuer factory) |
| `@udibo/oauth2/testing/contract` | `TenantContractMachineClientOptions` | `Udibo::OAuth2::Testing::FakeTenant#add_machine_client` (Fixture scopes and permissions) |
| `@udibo/oauth2/testing/contract` | `TenantContractMachinePermission` | `Udibo::OAuth2::Testing::FakeTenant#add_machine_client` (Fixture scopes and permissions) |
| `@udibo/oauth2/testing/contract` | `TenantContractOptions` | `Udibo::OAuth2::Testing::Contracts.tenant` (One shared suite with an issuer factory) |
| `@udibo/oauth2/testing/contract` | `TenantContractProfile` | `Udibo::OAuth2::Testing::FakeTenant#add_user` (Profile keyword arguments) |
| `@udibo/oauth2/testing/contract` | `TenantContractSignInOptions` | `Udibo::OAuth2::Testing::FakeTenant#sign_in_as` (The shared runner tracks continued browsers) |
| `@udibo/oauth2/testing/contract` | `TenantContractTokens` | `Udibo::OAuth2::Testing::Contracts.tenant` (Wire JSON consumed by the shared runner) |
| `@udibo/oauth2/testing/contract` | `IdentityUserContractProfile` | `Udibo::OAuth2::Testing::Contracts.identity_user_store` (Store factory and account records) |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractFixture` | `Udibo::OAuth2::Testing::Contracts.identity_user_store` (Store factory and account records) |
| `@udibo/oauth2/testing/contract` | `IdentityUserStoreContractOptions` | `Udibo::OAuth2::Testing::Contracts.identity_user_store` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runIdentityUserStoreContractTests` | `Udibo::OAuth2::Testing::Contracts.identity_user_store` |
| `@udibo/oauth2/testing/contract` | `IdentitySessionContractState` | `Udibo::OAuth2::Testing::Contracts.listable_session_service` (Session state symbols passed to the seed callable) |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractFixture` | `Udibo::OAuth2::Testing::Contracts.listable_session_service` (Service factory block) |
| `@udibo/oauth2/testing/contract` | `ListableSessionServiceContractOptions` | `Udibo::OAuth2::Testing::Contracts.listable_session_service` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractFixture` | `Udibo::OAuth2::Testing::Contracts.revocable_session_service` (Service factory block) |
| `@udibo/oauth2/testing/contract` | `RevocableSessionServiceContractOptions` | `Udibo::OAuth2::Testing::Contracts.revocable_session_service` (Contract kit fixture arguments) |
| `@udibo/oauth2/testing/contract` | `runListableSessionServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.listable_session_service` |
| `@udibo/oauth2/testing/contract` | `runRevocableSessionServiceContractTests` | `Udibo::OAuth2::Testing::Contracts.revocable_session_service` |
| `@udibo/oauth2/crypto` | `timingSafeEqualString` | `Udibo::OAuth2::Crypto.secure_equal?` (Digest comparison) |
| `@udibo/oauth2/crypto` | `base64urlEncode` | `Udibo::OAuth2::Crypto.base64url` (Binary string input) |
| `@udibo/oauth2/crypto` | `base64urlDecode` | `Udibo::OAuth2::Crypto.decode` (Binary string output) |
| `@udibo/oauth2/crypto` | `randomToken` | `Udibo::OAuth2::Crypto.random_token` (Wrapped credential) |
| `@udibo/oauth2/crypto` | `deriveSealKey` | `Udibo::OAuth2::Sealer.new` (Purpose-specific key) |
| `@udibo/oauth2/crypto` | `seal` | `Udibo::OAuth2::Sealer#seal` (Authenticated bytes) |
| `@udibo/oauth2/crypto` | `unseal` | `Udibo::OAuth2::Sealer#open` (Authenticated bytes) |
| `@udibo/oauth2/crypto` | `sealJson` | `Udibo::OAuth2::Sealer#seal_json` (Authenticated JSON) |
| `@udibo/oauth2/crypto` | `unsealJson` | `Udibo::OAuth2::Sealer#open_json` (Authenticated JSON) |
| `@udibo/oauth2/crypto` | `sha256Hash` | `Udibo::OAuth2::Crypto.sha256` (Hex digest) |
| `@udibo/oauth2/crypto` | `toArrayBuffer` | Ruby uses binary strings |
| `@udibo/oauth2/clock` | `Clock` | `Udibo::OAuth2::Clock` |
| `@udibo/oauth2/clock` | `systemClock` | `Udibo::OAuth2::Clock.new` (Default clock) |
| `@udibo/oauth2/clock` | `epochSeconds` | `Udibo::OAuth2::Clock#now` (Use Time#to_i) |
| `@udibo/oauth2/url` | `DEFAULT_MAX_RETURN_TO_LENGTH` | `Udibo::OAuth2::DEFAULT_MAX_RETURN_TO_LENGTH` (UTF-16 code units) |
| `@udibo/oauth2/url` | `SafeReturnToOptions` | `Udibo::OAuth2.safe_return_to` (Trusted fallback and max_length) |
| `@udibo/oauth2/url` | `safeReturnTo` | `Udibo::OAuth2.safe_return_to` (Trusted fallback and max_length) |
| `@udibo/oauth2/url` | `LoginContinuationOptions` | `Udibo::OAuth2.login_continuation` (Trusted continuation settings) |
| `@udibo/oauth2/url` | `loginContinuation` | `Udibo::OAuth2.login_continuation` (Trusted continuation settings) |
