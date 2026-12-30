# TypeScript to Java export map

This inventory covers 888 public TypeScript exports, grouped by import path. Java names are in the `com.udibo.oauth2` module unless another package or artifact is named. Browser components use the TypeScript implementation. A Pending row names the issue that ports it.

Regenerate from the repository with `node java/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints.

## `@udibo/oauth2/server`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `AccessTokenFormat` | AccessTokenFormat (enum) | Available |
| `ClientCredentials` | ClientCredentials (record; clientSecret is a Secret) | Available |
| `Client` | Client (interface; safe defaults for everything but id()) | Available |
| `AuthorizeAuthenticationRequest` | `AuthorizeAuthenticationRequest<C>` (record: authentication, client, requestedScope, redirectUri) | Available |
| `AuthenticationContext` | AuthenticationContext (record: authTime as an Instant, acr, amr) | Available |
| `AuthenticationRequest` | AuthenticationRequest (record: prompt, maxAge, acrValues, resource, actor) | Available |
| `ActorClaim` | ActorClaim (record: sub, clientId, act; at most ActorClaim.MAX_DEPTH deep) | Available |
| `IntrospectionResponse` | the ordered `Map<String, Object>` AuthorizationServer.handleIntrospectionRequest writes; IntrospectionTokenReader reads one | Available |
| `RefreshToken` | `RefreshToken<C, U>` (record: token, refreshToken as a Secret, refreshTokenExpiresAt, familyId, familyCreatedAt, rotatedAt) | Available |
| `Token` | `Token<C extends Client, U extends User>` (record with a builder) | Available |
| `TokenConfirmation` | TokenConfirmation (record: jkt) | Available |
| `TokenResponse` | ClientToken (what DirectClient answers after validating the RFC 6749 §5.1 response; credentials are Secrets) | Available |
| `User` | User (interface) | Available |
| `OAuth2Types` | Type parameters TClient extends Client and TUser extends User (rule 5) | Language-specific |
| `Scope` | Scope | Available |
| `ScopeSyntaxError` | ScopeSyntaxException (extends IllegalArgumentException) | Available |
| `isSecretPlaceholder` | Secret.isPlaceholder(String) | Available |
| `Secret` | Secret | Available |
| `SECRET_PLACEHOLDER` | Secret.PLACEHOLDER | Available |
| `SecretInput` | Java overloads take String or Secret where TypeScript takes either | Language-specific |
| `Authorization` | Authorization (record; Authorization.of(Token) on the resource server) | Available |
| `authorizationFromClaims` | Authorization.fromClaims(Map, Scope) | Available |
| `AuthorizationFailure` | AuthorizationFailure (sealed: Organization and Missing with Kind ROLE, ORG_ROLE, PERMISSION) | Available |
| `AuthorizationInit` | the Authorization record's constructor | Available |
| `OrganizationContext` | OrganizationContext (record) | Available |
| `OrganizationMatch` | OrganizationMatch (sealed: OrganizationMatch.id and OrganizationMatch.slug) | Available |
| `OrganizationRequirement` | OrganizationRequirement (sealed: OrganizationRequirement.any and OrganizationRequirement.is) | Available |
| `RequireConditions` | RequireConditions (record with a builder); ResourceServer.authenticate(HttpRequest, RequireConditions) and ResourceServer.authorize | Available |
| `AccessDeniedError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `AccountSelectionRequiredError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `AuthorizationPendingError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `ConsentRequiredError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `ExpiredTokenError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InsufficientPermissionsError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InsufficientScopeError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InteractionRequiredError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidClientError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidDpopProofError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidGrantError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidRequestError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidScopeError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidTokenError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `InvalidTargetError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `isLocalOAuth2Error` | instanceof OAuth2Exception | Available |
| `isOAuth2Error` | instanceof OAuth2Exception or UpstreamOAuth2Exception | Available |
| `isUpstreamOAuth2Error` | instanceof UpstreamOAuth2Exception | Available |
| `LoginRequiredError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `OAuth2Error` | OAuth2Exception (extends udibo-http-error's HttpException) | Available |
| `RequestNotSupportedError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `RequestUriNotSupportedError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `ServerError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `SlowDownError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `TemporarilyUnavailableError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `toOAuth2Error` | OAuth2Exception.from(Throwable) | Available |
| `UnauthorizedClientError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `UnsupportedGrantTypeError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `UnsupportedResponseTypeError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `UnsupportedTokenTypeError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `UseDpopNonceError` | OAuth2Exception.builder(`ErrorCode.Standard.<code>`) | Available |
| `OAuth2ErrorClass` | OAuth2Exception.builder(ErrorCode.Standard) | Available |
| `OAuth2ErrorOptions` | OAuth2Exception.Builder | Available |
| `OAuth2ProblemDetailsExtensions` | OAuth2Exception.code(), description() and uri(); OAuth2Exception.Builder.extension | Available |
| `AuthenticationOutcome` | the authenticationContext and reauthenticated arguments of AuthenticationRequest.shortfall and satisfiedBy | Available |
| `satisfiesAuthenticationRequest` | AuthenticationRequest.satisfiedBy(context, reauthenticated, now) (shortfall gives the reason) | Available |
| `TokenReader` | `TokenReader<C, U>` (interface; getToken throws Exception, null refuses) | Available |
| `DPOP_SIGNING_ALGORITHMS` | DpopVerifier.SIGNING_ALGORITHMS | Available |
| `MemoryDpopReplayStore` | MemoryDpopReplayStore (refuses new proofs when full rather than forgetting live ones) | Available |
| `verifyDpopProof` | DpopVerifier.verify(proof, Target); the caller reads the DPoP header | Available |
| `DpopNonceOptions` | DpopVerifier.NoncePolicy (challenge(nonce) answers null to accept or the fresh nonce to send in DPoP-Nonce) | Available |
| `DpopOptions` | DpopVerifier.builder() (replayStore, maxAge, maxFuture, noncePolicy, clock), passed to AuthorizationServer.Builder.dpop and ResourceServer.Builder.dpop | Available |
| `DpopProof` | DpopProof (record: thumbprint, publicJwk) | Available |
| `DpopProofTarget` | DpopVerifier.Target (record; the nonce requirement is the verifier's NoncePolicy) | Available |
| `DpopReplayStore` | DpopReplayStore (interface; spend throws Exception) | Available |
| `checkRedirectUriPattern` | RedirectUris.checkPattern (answers null when the pattern is safe) | Available |
| `isRedirectUriPattern` | RedirectUris.isPattern | Available |
| `matchRedirectUri` | RedirectUris.match (answers null when nothing matches) | Available |
| `IsPublicSuffix` | RedirectUris.IsPublicSuffix (functional interface; no I/O, so no throws Exception) | Available |
| `RedirectUriPatternRule` | RedirectUris.PatternRule (enum; value() is the TypeScript spelling) | Available |
| `RedirectUriPatternViolation` | RedirectUris.PatternViolation (record) | Available |

## `@udibo/oauth2/server/authorization`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `EndSessionContext` | `EndSessionContext<C>` (record) | Available |
| `EndSessionResult` | EndSessionResult (record; NONE, of(headers, fallback) and refused(fallback)) | Available |
| `EndSessionFn` | `EndSessionHandler<C>` (functional interface; endSession throws Exception, null means EndSessionResult.NONE) | Available |
| `UncheckedServices` | not needed: AuthorizationServer.Builder.grant(`Grant<C, U, ? super S>`) checks each grant's services type at compile time | Available |
| `ServedBy` | not needed: AuthorizationServer.Builder.grant(`Grant<C, U, ? super S>`) checks each grant's services type at compile time | Available |
| `AuthorizationServerGrants` | AuthorizationServer.Builder.grant(grant), repeated (duplicate grant types refused); AuthorizationServer.grants() | Available |
| `AuthorizationServerServices` | the S type parameter of `AuthorizationServer<C, U, S extends GrantServices<C, U>>` | Available |
| `AuthorizationServerContext` | `AuthorizationServerContext<S>` (record with builder; endpoint overrides keyed by AuthorizationServerEndpoint) | Available |
| `AuthorizationServerOptions` | AuthorizationServer.Builder (AuthorizationServer.builder(context): grant, clock, signingKeys, scopesSupported, dpop and the other options) | Available |
| `RotatedOutRevocationEvent` | `RotatedOutRevocationEvent<C, U>` (record), delivered to AuthorizationServer.Builder.onRotatedOutRevocation | Available |
| `AuthorizeAuthenticationRequest` | `AuthorizeAuthenticationRequest<C>` (record: authentication, client, requestedScope, redirectUri) | Available |
| `AuthenticateUserFn` | `UserAuthenticator<C, U>` (answers a sealed UserAuthentication: SignedIn, Denied or Reply) | Available |
| `HandleConsentFn` | `ConsentHandler<C, U>` (answers a sealed ConsentDecision: Approved, Declined or Reply) | Available |
| `ResolvedEndpoints` | AuthorizationServer.resolveEndpoints(request) (`Map<AuthorizationServerEndpoint, String>`) | Available |
| `EndpointKey` | AuthorizationServerEndpoint (enum) | Available |
| `BUILT_IN_GRANT_TYPES` | GrantType.Standard.values() | Available |
| `isGrantType` | GrantType.isValid | Available |
| `ENDPOINT_PATHS` | AuthorizationServerEndpoint.path() | Available |
| `ENDPOINT_METHODS` | AuthorizationServerEndpoint.methods() | Available |
| `AuthorizationServerConstructor` | AuthorizationServer.builder(context) or AuthorizationServer.builder(resolver) | Available |
| `AuthorizationServer` | `AuthorizationServer<C, U, S>` (handle*Request methods over oauth2.http) | Available |
| `localAuthServerFetch` | AuthorizationServer.localTransport() answers an HttpTransport for DirectClient.Builder.transport | Available |
| `AuthenticatedClient` | AuthenticatedClient (record) | Available |
| `authenticateRequestClient` | ClientAuthentication.authenticateRequest(request, form, clientService) | Available |
| `ClientAuthenticationMethod` | ClientAuthenticationMethod (record; NONE, CLIENT_SECRET_BASIC, CLIENT_SECRET_POST) | Available |
| `acceptScope` | Grants.acceptScope | Available |
| `bindingExtensions` | TokenRequestBinding.extensions() | Available |
| `capAtFamilyExpiry` | Grants.capAtFamilyExpiry (returns the clamped IssuedToken; records are immutable) | Available |
| `generateToken` | Grants.generateToken (returns an unsaved IssuedToken) | Available |
| `GenerateTokenRequest` | GenerateTokenRequest (record with builder) | Available |
| `Grant` | `Grant<C, U, S extends GrantServices>` (interface; token answers an IssuedToken) | Available |
| `GrantOptions` | the clock and resourceIndicators methods on each grant's Builder | Available |
| `GrantServiceRequirements` | not needed: the services type S states what a grant calls, and javac checks it | Available |
| `grantServiceRequirements` | not needed: the services type S states what a grant calls, and javac checks it | Available |
| `GrantServices` | GrantServices (interface; GrantServices.of) | Available |
| `GrantSettings` | GrantSettings (record) | Available |
| `grantSettings` | new GrantSettings(allowRefreshToken, clock) or GrantSettings.of(allowRefreshToken) | Available |
| `parseScope` | Grants.parseScope | Available |
| `saveIssuedToken` | Grants.saveIssuedToken | Available |
| `TokenRequest` | TokenRequest (record: HttpRequest, Form, PrepareResponse) | Available |
| `TokenRequestBinding` | TokenRequestBinding (record; NONE) | Available |
| `AuthorizationCodeGrant` | AuthorizationCodeGrant | Available |
| `AuthorizationCodeGrantOptions` | AuthorizationCodeGrant.Builder (allowRefreshToken, clock, challengeMethods, requirePkce, requireClientAuthentication, resourceIndicators, onCodeReuse) | Available |
| `AuthorizationCodeGrantServices` | AuthorizationCodeGrantServices (GrantServices with an AuthorizationCodeTokenStore and an AuthorizationCodeService) | Available |
| `CodeReuseEvent` | CodeReuseEvent (record) | Available |
| `GenerateAuthorizationCodeOptions` | GenerateAuthorizationCodeRequest (record with a builder) | Available |
| `ClientCredentialsGrant` | ClientCredentialsGrant | Available |
| `ClientCredentialsGrantOptions` | ClientCredentialsGrant.Builder (clock, resourceIndicators) | Available |
| `ClientCredentialsGrantServices` | GrantServices | Available |
| `checkClientTokenSizes` | ClientTokenSizes.check(Client, ClientTokenSizes.Options) | Available |
| `CheckClientTokenSizesOptions` | ClientTokenSizes.Options.builder(signingKeys, issuer): clock, withoutIdToken, idTokenClaims, accessTokenClaims, subject, audience, scope, maxIdTokenBytes, maxAccessTokenBytes | Available |
| `ClientTokenSizes` | ClientTokenSizes (record) | Available |
| `jwtTokenGenerator` | JwtTokenGenerator.builder(SigningKeyProvider, String issuer) | Available |
| `JwtTokenGeneratorOptions` | JwtTokenGenerator.Builder audience, lifetime (Duration), maxTokenBytes, noMaxTokenBytes, clock and userClaims (UserClaims) | Available |
| `DEFAULT_MAX_ACCESS_TOKEN_BYTES` | JwtTokenGenerator.DEFAULT_MAX_ACCESS_TOKEN_BYTES | Available |
| `DEFAULT_MAX_ID_TOKEN_BYTES` | AuthorizationServer.DEFAULT_MAX_ID_TOKEN_BYTES | Available |
| `exportSigningKeyJwk` | SigningKey.exportJwk() (returns the private JWK JSON as a Secret) | Available |
| `GenerateSigningKeyOptions` | SigningKey.generate(SigningAlgorithm) | Available |
| `generateSigningKey` | SigningKey.generate(SigningAlgorithm) | Available |
| `importSigningKeyJwk` | SigningKey.fromJwk(Secret) and fromJwk(Map) | Available |
| `RotatingSigningKeyProvider` | RotatingSigningKeyProvider | Available |
| `RotatingSigningKeyProviderOptions` | RotatingSigningKeyProvider(List current, List previous) | Available |
| `SIGNING_ALGORITHMS` | SigningAlgorithm.values() | Available |
| `SigningAlgorithm` | SigningAlgorithm (enum; value() is the JOSE name, fromValue parses it) | Available |
| `SigningKey` | SigningKey (final class; toString names kid and alg only) | Available |
| `SigningKeyProvider` | SigningKeyProvider (interface; signingKey(@Nullable SigningAlgorithm) and publicJwks() throw Exception) | Available |
| `signJwt` | SigningKey.signJwt(Map payload, Map header) | Available |
| `StaticSigningKeyProvider` | StaticSigningKeyProvider | Available |
| `JwtAccessTokenClient` | Client.id(), accessTokenFormat() and accessTokenSignedResponseAlg() | Available |
| `TokenSize` | ClientTokenSizes.TokenSize (record) | Available |
| `verifyJwt` | SigningKey.verifyJwt(String, Map) and verifyJwt(String, Map, Clock, boolean ignoreExpiration) (Optional) | Available |
| `VerifyJwtOptions` | SigningKey.verifyJwt(String, Map, Clock, boolean ignoreExpiration) | Available |
| `RefreshTokenGrant` | RefreshTokenGrant | Available |
| `RefreshTokenGrantOptions` | RefreshTokenGrant.Builder (clock, onTokenReuse, replayGrace as a Duration, resourceIndicators) | Available |
| `RefreshTokenGrantServices` | RefreshTokenGrantServices (GrantServices with a RefreshTokenStore) | Available |
| `TokenReuseEvent` | TokenReuseEvent (record) | Available |
| `PasswordGrant` | `PasswordGrant<C, U>` (builder; `Grant<C, U, PasswordGrantServices<C, U>>`) | Available |
| `PasswordGrantOptions` | PasswordGrant.Builder (allowRefreshToken, clock) | Available |
| `PasswordGrantServices` | PasswordGrantServices (interface; PasswordGrantServices.of) | Available |
| `DeviceAuthorizationGrant` | DeviceAuthorizationGrant (builder; initiateDeviceAuthorization and token) | Available |
| `DeviceAuthorizationGrantOptions` | DeviceAuthorizationGrant.Builder allowRefreshToken and clock | Available |
| `DeviceAuthorizationGrantServices` | DeviceAuthorizationGrantServices (GrantServices with a DeviceCodeTokenStore and a DeviceAuthorizationService) | Available |
| `TokenExchangeGrant` | TokenExchangeGrant (builder; GRANT_TYPE, ACCESS_TOKEN_TYPE and PARAMETERS constants) | Available |
| `TokenExchangeContext` | TokenExchangeContext (record) | Available |
| `TokenExchangeEvent` | TokenExchangeEvent (record; issued is a boolean, error an Exception) | Available |
| `TokenExchangeGrantOptions` | TokenExchangeGrant.Builder resourceIndicators, maxActorDepth, issuer, allowMissingSubjectExpiryForIssuer, mayAct, impersonation, allowPublicClient, onExchange, signingKeys and clock | Available |
| `TokenExchangeGrantServices` | GrantServices (the grant needs no more) | Available |
| `AccessTokenExtensions` | AccessTokenExtensions (record; NONE) | Available |
| `AccessTokenRequest` | AccessTokenRequest (record; of(client, user)) | Available |
| `AuthorizationCodeTokenStore` | AuthorizationCodeTokenStore (interface; exchangeCode, revokeCode) | Available |
| `CodeExchange` | CodeExchangeOutcome (sealed: Exchanged, Claimed, Refused); CodeExchange already names the DirectClient callback record | Available |
| `defaultTokenPolicy` | DefaultTokenPolicy.create() or DefaultTokenPolicy.builder() | Available |
| `DefaultTokenPolicyOptions` | DefaultTokenPolicy.Builder (Duration lifetimes, clock) | Available |
| `DeviceCodeTokenStore` | DeviceCodeTokenStore (TokenStore with exchangeDeviceCode answering CodeExchangeOutcome) | Available |
| `opaqueTokenGenerator` | TokenGenerator.opaque() | Available |
| `RefreshTokenRequest` | RefreshTokenRequest (record) | Available |
| `RefreshTokenStore` | RefreshTokenStore (interface; rotate, hasLiveRefreshToken, isWithinReplayGrace) | Available |
| `ResourcePolicy` | ResourcePolicy (functional interface) | Available |
| `ResourcePolicyContext` | ResourcePolicyContext (record) | Available |
| `ScopeDecision` | ScopeDecision (sealed: Accept, Grant, Reject) | Available |
| `TokenGenerator` | TokenGenerator (interface; returns Secret) | Available |
| `TokenPolicy` | TokenPolicy (interface) | Available |
| `TokenStore` | TokenStore (interface; save takes a Token, saveRefreshToken a RefreshToken) | Available |
| `TokenTypeHint` | TokenTypeHint (enum; TokenTypeHint.fromWire ignores unknown hints) | Available |
| `ClientService` | ClientService (interface; methods throw Exception) | Available |
| `AuthorizationCodeServiceDefaults` | AuthorizationCodeService default methods | Available |
| `authorizationCodeServiceDefaults` | the default methods of AuthorizationCodeService (generateCode, expiresAt, lifetime, clock) | Available |
| `AuthorizationCodeServiceDefaultsOptions` | AuthorizationCodeService.lifetime() and clock() | Available |
| `AuthorizationCodeService` | AuthorizationCodeService (interface; generateCode, expiresAt, lifetime and clock have defaults) | Available |
| `DeviceAuthorizationKey` | DeviceAuthorizationKey (sealed: DeviceCode(Secret) | UserCode(Secret)) | Available |
| `DeviceAuthorizationService` | DeviceAuthorizationService (interface; lifetime is required; interval, clock, generateDeviceCode, generateUserCode and expiresAt have defaults) | Available |
| `deviceAuthorizationKey` | DeviceAuthorizationKey.of(DeviceAuthorization) | Available |
| `UserService` | UserService (interface; methods throw Exception) | Available |
| `AuthorizationCode` | AuthorizationCode (record with a builder; code is a Secret) | Available |
| `AuthorizeParameters` | the server parses the authorize query itself; hooks receive AuthorizeAuthenticationRequest and AuthenticationRequest | Language-specific |
| `AuthenticationRequest` | AuthenticationRequest (record: prompt, maxAge, acrValues, resource, actor) | Available |
| `AuthenticationOutcome` | the authenticationContext and reauthenticated arguments of AuthenticationRequest.shortfall and satisfiedBy | Available |
| `satisfiesAuthenticationRequest` | AuthenticationRequest.satisfiedBy(context, reauthenticated, now) (shortfall gives the reason) | Available |
| `DeviceAuthorization` | DeviceAuthorization (record; deviceCode and userCode are Secrets, interval a Duration; builder and toBuilder) | Available |
| `AuthorizationServerMetadata` | AuthorizationServer.metadata(context) (ordered `Map<String, Object>`) | Available |
| `DeviceAuthorizationResponse` | DeviceAuthorizationResponse (record; deviceCode, userCode and verificationUriComplete are Secrets, expiresAt an Instant) | Available |
| `ErrorResponse` | OAuth2Exception.toOAuth2Json() with OAUTH2_MEDIA_TYPE | Available |
| `OAuth2ErrorCode` | ErrorCode (sealed: ErrorCode.Standard enum and ErrorCode.Other) | Available |
| `challengeMethods` | Pkce.CHALLENGE_METHODS | Available |
| `CODE_VERIFIER_MAX_LENGTH` | Pkce.CODE_VERIFIER_MAX_LENGTH | Available |
| `CODE_VERIFIER_MIN_LENGTH` | Pkce.CODE_VERIFIER_MIN_LENGTH | Available |
| `CODE_VERIFIER_PATTERN` | Pkce.isValidCodeVerifier(String) (no regex is exported) | Available |
| `generateCodeChallenge` | Pkce.codeChallenge(Secret) | Available |
| `generateCodeVerifier` | Pkce.generateCodeVerifier() (returns a Secret) | Available |
| `generateState` | Pkce.generateState() | Available |
| `getChallengeMethod` | Pkce.challengeMethod(Map, String) | Available |
| `validateCodeChallenge` | Pkce.isValidCodeChallenge(String, String) | Available |
| `validateCodeVerifier` | Pkce.isValidCodeVerifier(String) | Available |
| `verifyCodeChallenge` | Pkce.verifyCodeChallenge(Secret, String, String) (constant time) | Available |
| `ChallengeMethod` | Pkce.ChallengeMethod | Available |
| `ChallengeMethods` | `Map<String, Pkce.ChallengeMethod>` | Available |
| `encodeBasicAuth` | BasicAuth.encode(String, Secret) and BasicAuth.encode(String, String) | Available |
| `parseBasicAuth` | BasicAuth.parse(String) | Available |
| `tryParseBasicAuth` | BasicAuth.tryParse(String) | Available |
| `BasicAuth` | BasicAuth (record; pass is a Secret) | Available |
| `checkRedirectUriPattern` | RedirectUris.checkPattern (answers null when the pattern is safe) | Available |
| `isRedirectUriPattern` | RedirectUris.isPattern | Available |
| `matchRedirectUri` | RedirectUris.match (answers null when nothing matches) | Available |
| `IsPublicSuffix` | RedirectUris.IsPublicSuffix (functional interface; no I/O, so no throws Exception) | Available |
| `RedirectUriPatternRule` | RedirectUris.PatternRule (enum; value() is the TypeScript spelling) | Available |
| `RedirectUriPatternViolation` | RedirectUris.PatternViolation (record) | Available |

## `@udibo/oauth2/server/resource`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `BEARER_TOKEN` | ResourceServer.BEARER_TOKEN (Pattern) | Available |
| `DPOP_TOKEN` | ResourceServer.DPOP_TOKEN (Pattern) | Available |
| `ResourceServerServices` | the TokenReader passed to ResourceServer.builder | Available |
| `ResourceServerContext` | ResourceServer.Builder.origin; per-request services are separate ResourceServer instances | Available |
| `ResourceServerOptions` | ResourceServer.Builder | Available |
| `AuthenticatedContext` | the `Token<C, U>` ResourceServer.authenticate returns | Available |
| `ResourceServerConstructor` | ResourceServer.builder(TokenReader) | Available |
| `ResourceServer` | `ResourceServer<C, U>` (framework-neutral; authenticate(HttpRequest) returns the Token or throws OAuth2Exception with its challenge) | Available |
| `CombinedTokenReader` | `CombinedTokenReader<C, U>` | Available |
| `CombinedTokenReaderOptions` | the CombinedTokenReader constructor arguments | Available |
| `IntrospectionTokenReader` | `IntrospectionTokenReader<C, U>` (over a confidential DirectClient) | Available |
| `IntrospectionTokenReaderOptions` | IntrospectionTokenReader.Builder (timeouts and limits come from the DirectClient) | Available |
| `JwksTokenReader` | `JwksTokenReader<C, U>` | Available |
| `JwksTokenReaderOptions` | JwksTokenReader.Builder (client and user take a ClaimProjection) | Available |
| `JwtAccessTokenClaims` | `Map<String, @Nullable Object>` passed to a ClaimProjection | Available |

## `@udibo/oauth2/server/public-suffix`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `isPublicSuffix` | PublicSuffixList.isPublicSuffix (pass PublicSuffixList::isPublicSuffix as a RedirectUris.IsPublicSuffix) | Available |
| `publicSuffixListInfo` | PublicSuffixList.info() (PublicSuffixList.ListInfo record) | Available |

## `@udibo/oauth2/client`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `BaseLoginOptions` | the returnTo argument of OAuth2Client.login | Available |
| `BaseOptions` | DirectClient.Builder.transport | Available |
| `LoginRedirect` | the String OAuth2Client.login returns | Available |
| `LogoutOptions` | the returnTo argument of OAuth2Client.logout | Available |
| `LogoutRedirect` | the String (or null) OAuth2Client.logout returns | Available |
| `OAuth2Client` | OAuth2Client (interface); ClientSession.applicationClient returns the direct one | Available |
| `SessionState` | SessionState (record; sessionExpiresIn is a Duration) | Available |
| `SIGNED_OUT` | SessionState.SIGNED_OUT | Available |
| `UserInfoClaims` | `Map<String, Object>` (verified ID token claims or DirectClient.userInfo) | Available |
| `BffClient` | Browser UI | TypeScript |
| `BffClientOptions` | Browser UI | TypeScript |
| `BffEndpoints` | Browser UI | TypeScript |
| `AuthorizationCallbackResult` | CodeExchange, from DirectClient.callback | Available |
| `AuthorizationRedirect` | the String URL DirectClient.authorize returns; state stays in AuthRequestStorage | Available |
| `AuthorizedRequest` | an http.HttpRequest passed to DirectClient.authorizeResourceRequest or sendResource | Available |
| `AuthorizationServerEndpoints` | DirectClient.Builder.endpoint(name, url) | Available |
| `DeviceAuthorizationOptions` | the Scope argument of DirectClient.startDeviceAuthorization | Available |
| `DirectClient` | DirectClient (holds no user's tokens; ClientSession holds one user's) | Available |
| `DirectClientOptions` | DirectClient.Builder | Available |
| `ExchangeOptions` | the storage, browserBinding, redirectUri and callbackUrl arguments of DirectClient.callback; its origin is VerifyIssuerOptions | Available |
| `RefreshExchangeOptions` | the Scope argument of DirectClient.refresh; its origin is VerifyIssuerOptions | Available |
| `ExchangeResult` | CodeExchange (record: the ClientToken plus the values recorded at sign-in) | Available |
| `IntrospectionResult` | `Map<String, @Nullable Object>` from DirectClient.introspect | Available |
| `LoginOptions` | AuthorizeOptions (record with a builder; passed to DirectClient.authorize); origin moves the authorization endpoint, and the caller passes the redirect URI at that origin | Available |
| `LogoutTokenSubject` | bff.LogoutCriteria (record with sub and a Secret sid) | Available |
| `PollDeviceTokenOptions` | the interval and expiresAt arguments of DirectClient.pollDeviceToken; DirectClient.Builder.sleeper waits | Available |
| `PrivateNetworkRefusedError` | UpstreamOAuth2Exception (server_error) caused by HttpTransportException of kind REFUSED | Available |
| `VerifyIssuerOptions` | VerifyIssuerOptions (record: origin); taken by DirectClient.callback, exchangeAuthorizationCode, refresh and verifyIdToken | Available |
| `createDpopProof` | DpopKey.proof(method, target, accessToken, nonce, clock) | Available |
| `DpopKey` | DpopKey (ES256; generate() or fromJwk(privateJwk); thumbprint()) | Available |
| `DpopProofClaims` | the arguments of DpopKey.proof | Available |
| `generateDpopKey` | DpopKey.generate() | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | MemoryDiscoveryCache.DEFAULT_MAX_ENTRIES | Available |
| `DEFAULT_DISCOVERY_TTL_MS` | MemoryDiscoveryCache.DEFAULT_TTL (Duration) | Available |
| `DiscoveryCache` | DiscoveryCache (interface; resolve(issuer, Loader) throws Exception) | Available |
| `DiscoveryCacheEntry` | DiscoveryEntry (record; metadata is the JSON text, Instant.MAX never expires) | Available |
| `MemoryDiscoveryCache` | MemoryDiscoveryCache | Available |
| `MemoryDiscoveryCacheOptions` | MemoryDiscoveryCache.Builder | Available |
| `AuthenticatedEvent` | ClientEvent.Authenticated (tokens without the refresh token) | Available |
| `ErrorEvent` | ClientEvent.Failed | Available |
| `LoggedOutEvent` | ClientEvent.LoggedOut (Reason USER or INVALID_GRANT) | Available |
| `OAuth2ClientEvent` | ClientEvent (sealed interface) | Available |
| `OAuth2ClientEventListener` | `Consumer<ClientEvent>` passed to ClientSession.subscribe or ClientEvents.subscribe | Available |
| `TokenRefreshedEvent` | ClientEvent.TokenRefreshed (tokens without the refresh token) | Available |
| `AuthRequestRecord` | AuthRequestRecord (record; maxAge is a `Presence<Long>`, createdAt an Instant) | Available |
| `AuthRequestStorage` | AuthRequestStorage (interface; methods throw Exception) | Available |
| `MemoryAuthRequestStorage` | MemoryAuthRequestStorage (clear() removes only expired records, as Go's does) | Available |
| `MemoryAuthRequestStorageOptions` | MemoryAuthRequestStorage.Builder (lifetime is AuthRequestRecord.LIFETIME) | Available |
| `MemoryRefreshTokenStorage` | MemoryClientCredentialStore | Available |
| `MemoryTokenStorage` | MemoryClientCredentialStore, or DirectClient.newSession for a session kept in memory | Available |
| `RefreshTokenStorage` | ClientCredentialStore and ClientCredentialLease (the lease holds the whole ClientToken) | Available |
| `restoreAuthRequestRecord` | The application's deserializer builds an AuthRequestRecord | Language-specific |
| `restoreTokenBundle` | The application's deserializer builds a ClientToken | Language-specific |
| `StoredAuthRequestRecord` | An AuthRequestStorage persists AuthRequestRecord with the application's own serializer; core has no object mapper | Language-specific |
| `storedAuthRequestRecord` | The application's serializer reads the AuthRequestRecord record | Language-specific |
| `StoredTokenBundle` | A ClientCredentialStore persists ClientToken with the application's own serializer; core has no object mapper | Language-specific |
| `storedTokenBundle` | The application's serializer reads the ClientToken record (Secret.expose for each credential) | Language-specific |
| `TokenBundle` | ClientToken | Available |
| `TokenStorage` | ClientCredentialStore and ClientCredentialLease (DirectClient.openSession) | Available |
| `isSecretPlaceholder` | Secret.isPlaceholder(String) | Available |
| `Secret` | Secret | Available |
| `SECRET_PLACEHOLDER` | Secret.PLACEHOLDER | Available |
| `SecretInput` | Java overloads take String or Secret where TypeScript takes either | Language-specific |
| `checkPermissions` | PermissionChecker.check(Secret accessToken, `List<String>` permissions, CheckResource resource) | Available |
| `CheckPermissionsOptions` | PermissionChecker.builder(endpoint) (transport, timeout) and the arguments of PermissionChecker.check | Available |
| `CheckPermissionsResult` | CheckPermissionsResult (record; allowed(String)) | Available |
| `CheckResource` | CheckResource (record) | Available |
| `Authorization` | Authorization (record; Authorization.of(Token) on the resource server) | Available |
| `authorizationFromClaims` | Authorization.fromClaims(Map, Scope) | Available |
| `OrganizationContext` | OrganizationContext (record) | Available |
| `OrganizationMatch` | OrganizationMatch (sealed: OrganizationMatch.id and OrganizationMatch.slug) | Available |
| `OrganizationRequirement` | OrganizationRequirement (sealed: OrganizationRequirement.any and OrganizationRequirement.is) | Available |
| `isLocalOAuth2Error` | instanceof OAuth2Exception | Available |
| `isOAuth2Error` | instanceof OAuth2Exception or UpstreamOAuth2Exception | Available |
| `isUpstreamOAuth2Error` | instanceof UpstreamOAuth2Exception | Available |
| `OAuth2Error` | OAuth2Exception (extends udibo-http-error's HttpException) | Available |
| `IndexedDBRefreshTokenStorage` | Browser API | TypeScript |
| `IndexedDBRefreshTokenStorageOptions` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorage` | Browser API | TypeScript |
| `SessionStorageAuthRequestStorageOptions` | Browser API | TypeScript |

## `@udibo/oauth2/identity`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `DEFAULT_PBKDF2_ITERATIONS` | identity.Passwords.DEFAULT_PBKDF2_ITERATIONS | Available |
| `generateSalt` | identity.Passwords.generateSalt() / generateSalt(int) | Available |
| `hashPassword` | identity.Passwords.hashPassword(Secret password, String salt, int iterations) (Secret hex digest) | Available |
| `LEGACY_PBKDF2_ITERATIONS` | identity.Passwords.LEGACY_PBKDF2_ITERATIONS | Available |
| `PasswordCredential` | identity.PasswordCredential (record; hash and salt are Secret) | Available |
| `PasswordHasher` | identity.PasswordHasher (interface; hash, verify, needsRehash) | Available |
| `PasswordHashParams` | identity.PasswordHashParams (record) | Available |
| `PasswordIdentityService` | identity.PasswordIdentityService | Available |
| `PasswordIdentityServiceOptions` | the PasswordIdentityService(int iterations) constructor | Available |
| `PBKDF2_SHA256` | identity.Passwords.PBKDF2_SHA256 | Available |
| `verifyPassword` | identity.Passwords.verifyPassword(Secret password, String salt, Secret hash, int iterations) | Available |
| `classifyIdentifier` | identity.Identifiers.classify(identifier) | Available |
| `createIdentifierResolver` | identity.IdentifierResolver.builder().email(..).username(..).phone(..).build(); resolve(identifier) returns `Optional<U>` | Available |
| `IdentifierKind` | identity.IdentifierKind (enum EMAIL, USERNAME, PHONE) | Available |
| `IdentifierLookups` | `identity.UserLookup<U>` per kind, set on IdentifierResolver.Builder | Available |
| `CreatedToken` | identity.CreatedToken (record; token is a Secret) | Available |
| `CreateTokenOptions` | the TokenFlowService.create(purpose, subject, data, Duration ttl, invalidateExisting) arguments | Available |
| `MemoryTokenFlowStore` | testing.MemoryTokenFlowStore (udibo-oauth2-testing) | Available |
| `ResolvedToken` | identity.ResolvedToken (record) | Available |
| `TokenFlowRecord` | identity.TokenFlowRecord (record; times are Instants, data has no null values) | Available |
| `TokenFlowService` | identity.TokenFlowService | Available |
| `TokenFlowServiceOptions` | the TokenFlowService(store[, clock]) constructor | Available |
| `TokenFlowStore` | identity.TokenFlowStore (interface; get answers Optional) | Available |
| `TokenPurpose` | identity.TokenPurpose (String constants) | Available |
| `TokenStatus` | identity.TokenStatus (sealed: Valid, Invalid, Expired, Consumed) | Available |
| `buildResetUrl` | identity.DeliveryUrls.buildResetUrl(base, Secret token[, path]) | Available |
| `buildSignInUrl` | identity.DeliveryUrls.buildSignInUrl(base, Secret token[, path]) | Available |
| `buildTokenUrl` | identity.DeliveryUrls.buildTokenUrl(base, path, Secret token[, param]) | Available |
| `buildUnlockUrl` | identity.DeliveryUrls.buildUnlockUrl(base, Secret token[, path]) | Available |
| `buildVerificationUrl` | identity.DeliveryUrls.buildVerificationUrl(base, Secret token[, path]) | Available |
| `CodeDeliveryHook` | identity.CodeDeliveryHook (interface; deliver throws Exception) | Available |
| `CodeDeliveryMessage` | identity.CodeDeliveryMessage (record; code is a Secret, expiresAt an Instant) | Available |
| `DeliveryHook` | identity.DeliveryHook (interface; deliver throws Exception) | Available |
| `DeliveryHooks` | identity.DeliveryHooks (record with builder(); NONE) | Available |
| `DeliveryMessage` | identity.DeliveryMessage (record; token is a Secret, expiresAt an Instant) | Available |
| `createSignInLinkBinding` | identity.SignInLinkBinding.create([Secret held]) | Available |
| `SIGN_IN_LINK_BINDING_PARAM` | identity.SignInLinkBinding.PARAM | Available |
| `SignInLinkBinding` | identity.SignInLinkBinding (record; nonce is a Secret) | Available |
| `verifySignInLinkBinding` | identity.SignInLinkBinding.verify(Secret nonce, String binding) | Available |
| `isRecentlyAuthenticated` | identity.IdentitySessions.isRecentlyAuthenticated(Instant authenticatedAt, Duration maxAge, Instant now) | Available |
| `ListableSessionService` | identity.ListableSessionService (interface; extends RevocableSessionService) | Available |
| `RevocableSessionService` | identity.RevocableSessionService (interface) | Available |
| `SessionSummary` | identity.SessionSummary (record; times are Instants, userAgent and location nullable) | Available |
| `supportsSessionListing` | identity.IdentitySessions.supportsListing(service) | Available |
| `ConsumeSignInLinkOptions` | identity.ConsumeSignInLinkOptions (record; nonce is a Secret; NONE) | Available |
| `ConsumeSignInLinkResult` | identity.ConsumeSignInLinkResult (sealed: Success, Expired, Invalid, OtherBrowser) | Available |
| `IdentityRateLimiters` | identity.IdentityRateLimiters (record with builder(); NONE) | Available |
| `IdentityService` | `identity.IdentityService<U>` | Available |
| `IdentityServiceOptions` | identity.IdentityService.builder(users) (tokens, passwords, legacyVerifiers, failedSignInFloor, sleeper, normalizeIdentifier, resolveUnknownIdentifier, sessions, delivery, baseUrl, the four link TTLs, otp(EmailOtpService), passwordPolicy, rateLimiter, rateLimiters, lockout, protectionMode, onEvent, clock) | Available |
| `IdentityUser` | identity.IdentityUser (interface; id()) | Available |
| `IdentityUserStore` | `identity.IdentityUserStore<U>` (interface; lookups answer Optional, getLegacyCredential an `Optional<Secret>`) | Available |
| `ReplaceCredentialBinding` | identity.ReplaceCredentialBinding (record; legacyCredential is a Secret) | Available |
| `UnlockAccountResult` | identity.UnlockAccountResult (sealed: Success, Expired, Invalid) | Available |
| `VerifyEmailInput` | the IdentityService.verifyEmail(token, sessionUserId) arguments | Available |
| `VerifyEmailResult` | identity.VerifyEmailResult (sealed: Success, Expired, Invalid, SignInRequired, WrongAccount) | Available |
| `VerifySignInCodeResult` | identity.VerifySignInCodeResult (sealed: Success, Invalid) | Available |
| `EmailOtpService` | identity.EmailOtpService | Available |
| `EmailOtpServiceOptions` | identity.EmailOtpService.builder(store) (digits, ttl, maxAttempts, rateLimiter, protectionMode, clock) | Available |
| `MemoryOtpStore` | testing.MemoryOtpStore (udibo-oauth2-testing) | Available |
| `OtpRecord` | identity.OtpRecord (record; codeHash is a Secret, times are Instants) | Available |
| `OtpStore` | identity.OtpStore (interface; findActive answers Optional) | Available |
| `RequestedOtp` | identity.RequestedOtp (record) | Available |
| `RequestOtpOptions` | the EmailOtpService.request(email, purpose, OtpDelivery) arguments | Available |
| `VerifyOtpOptions` | the EmailOtpService.verify(email, purpose, Secret code) arguments | Available |
| `VerifyOtpResult` | identity.VerifyOtpResult (enum; value() is the status) | Available |
| `DefaultAccountLockout` | identity.DefaultAccountLockout | Available |
| `AccountLockout` | identity.AccountLockout (interface) | Available |
| `AccountLockoutOptions` | identity.DefaultAccountLockout.builder(store) (maxAttempts, lockDuration, clock) | Available |
| `LockoutFailureResult` | identity.LockoutAttempt (record) | Available |
| `LockoutRecord` | identity.LockoutRecord (record; lockedUntil is a nullable Instant) | Available |
| `LockoutStatus` | identity.LockoutStatus (record) | Available |
| `LockoutStore` | identity.LockoutStore (interface; lock(userId, failures, lockedUntil, now) answers the end in force or null) | Available |
| `MemoryLockoutStore` | testing.MemoryLockoutStore (udibo-oauth2-testing) | Available |
| `MemoryLockoutStoreOptions` | the MemoryLockoutStore(Duration ttl, int maxEntries, Clock clock) constructor | Available |
| `IdentityEvent` | identity.IdentityEvent (sealed interface of records; type() is the TypeScript name, retryAfter a Duration) | Available |
| `IdentityEventHook` | identity.IdentityEventHook (interface; a throw is logged by class name) | Available |
| `SignInCodeFailureReason` | identity.SignInCodeFailureReason (enum) | Available |
| `SignInFailureReason` | identity.SignInFailureReason (enum) | Available |
| `IdentityError` | identity.IdentityException (checked; code(), status(), retryAfter()) | Available |
| `IdentityErrorCode` | identity.IdentityErrorCode (enum; value() is the wire form) | Available |
| `IdentityErrorOptions` | the IdentityException constructor arguments (retryAfter is a Duration, cause a Throwable) | Available |
| `IdentityErrorStatus` | the int IdentityErrorCode.status() returns | Available |
| `identityErrorStatus` | IdentityErrorCode.status() | Available |
| `isIdentityError` | instanceof IdentityException | Available |
| `MemoryRateLimitStore` | identity.MemoryRateLimitStore (services default to it) | Available |
| `DefaultRateLimiter` | identity.DefaultRateLimiter | Available |
| `RateLimiter` | identity.RateLimiter (interface) | Available |
| `RateLimiterOptions` | identity.DefaultRateLimiter.builder(store) (limit, window, clock) | Available |
| `RateLimitResult` | identity.RateLimitResult (record; retryAfter is a Duration) | Available |
| `RateLimitStore` | identity.RateLimitStore (interface; increment(key, Duration window, Instant now) answers a RateLimitWindow) | Available |
| `CaptchaOutcome` | identity.CaptchaOutcome (record; decision is the CaptchaDecision enum) | Available |
| `CaptchaProvider` | identity.CaptchaProvider (interface; verify throws Exception) | Available |
| `CaptchaVerifyContext` | identity.CaptchaVerifyContext (record; EMPTY) | Available |
| `CaptchaVerifyResult` | identity.CaptchaVerifyResult (record) | Available |
| `verifyCaptcha` | identity.Captcha.verify(provider, token, context[, failOpen]) | Available |
| `VerifyCaptchaOptions` | the Captcha.verify(provider, token, context, failOpen) arguments | Available |
| `assertPasswordPolicy` | PasswordPolicy.enforce(Secret password) (throws IdentityException weak_password) | Available |
| `checkPasswordPolicy` | PasswordPolicy.check(Secret password) | Available |
| `PasswordPolicy` | identity.PasswordPolicy.builder() (minLength, maxLength, validator(PasswordValidator)) | Available |
| `PasswordPolicyResult` | identity.PasswordPolicy.Result (record; ok(), issues()) | Available |
| `BreachedPasswordOptions` | identity.BreachedPasswordValidator.builder() (threshold, failOpen, timeout, maxResponseBytes, transport, baseUrl, onEvent) | Available |
| `breachedPasswordValidator` | identity.BreachedPasswordValidator (a PasswordValidator) | Available |

## `@udibo/oauth2/identity/external`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `ExternalAuthError` | identity.external.ExternalAuthException (checked; provider(), code()) | Available |
| `ExternalAuthErrorCode` | identity.external.ExternalAuthErrorCode (enum; value() is the TypeScript string) | Available |
| `isExternalAuthError` | instanceof identity.external.ExternalAuthException | Available |
| `ExternalAuthorizationUrlInput` | identity.external.ExternalAuthorizationUrlInput (record; codeVerifier is a Secret) | Available |
| `ExternalAuthTransient` | identity.external.ExternalAuthTransient (record; codeVerifier is a Secret) | Available |
| `ExternalConnection` | Pending | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `ExternalConnectionProvider` | Pending | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `ExternalProfile` | identity.external.ExternalProfile (record; toString lists raw's names only) | Available |
| `ExternalProfileInput` | identity.external.ExternalProfileInput (record; code and codeVerifier are Secrets) | Available |
| `ExternalProvider` | identity.external.ExternalProvider (interface; methods throw Exception) | Available |
| `ExternalTokens` | Pending | [#1949](https://github.com/udibo/oauth2/issues/1949) |
| `restoreExternalAuthTransient` | identity.external.ExternalAuthTransient.fromJson(Secret) | Available |
| `StoredExternalAuthTransient` | the JSON ExternalAuthTransient.toJson() writes (a Secret, since it holds the PKCE verifier) | Available |
| `storedExternalAuthTransient` | identity.external.ExternalAuthTransient.toJson() | Available |
| `DEFAULT_MAX_TRANSIENT_AGE_MS` | identity.external.ExternalAuthFlow.DEFAULT_MAX_TRANSIENT_AGE (Duration) | Available |
| `ExternalAuthFinishInput` | the ExternalAuthFlow.finish(callback, transientState) arguments (callback is a URL, path and query, query, or form body) | Available |
| `ExternalAuthFlow` | identity.external.ExternalAuthFlow (ExternalAuthFlow.builder(provider)...build()) | Available |
| `ExternalAuthFlowOptions` | identity.external.ExternalAuthFlow.Builder | Available |
| `ExternalAuthStartInput` | the ExternalAuthFlow.start(redirectUri[, identity.external.ExternalAuthStart]) arguments | Available |
| `ExternalAuthStartResult` | identity.external.ExternalAuthStartResult (record: url, transientState) | Available |
| `oidcProvider` | identity.external.OidcProvider (OidcProvider.builder(issuer, clientId)...build() throws ExternalAuthException) | Available |
| `OidcProviderOptions` | identity.external.OidcProvider.Builder (clockTolerance(Duration) replaces clockToleranceSeconds; transport(HttpTransport) replaces fetch) | Available |
| `AzpPolicy` | identity.external.AzpPolicy (enum CONDITIONAL, IGNORE; value() is the TypeScript string) | Available |
| `DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES` | MemoryDiscoveryCache.DEFAULT_MAX_ENTRIES | Available |
| `DEFAULT_DISCOVERY_TTL_MS` | MemoryDiscoveryCache.DEFAULT_TTL (Duration) | Available |
| `DiscoveryCache` | DiscoveryCache (interface; resolve(issuer, Loader) throws Exception) | Available |
| `DiscoveryCacheEntry` | DiscoveryEntry (record; metadata is the JSON text, Instant.MAX never expires) | Available |
| `MemoryDiscoveryCache` | MemoryDiscoveryCache | Available |
| `MemoryDiscoveryCacheOptions` | MemoryDiscoveryCache.Builder | Available |
| `googleProvider` | identity.external.OidcProvider.google(clientId, clientSecret)...build() | Available |
| `GoogleProviderOptions` | the OidcProvider.Builder that OidcProvider.google answers | Available |
| `githubProvider` | identity.external.GithubProvider (GithubProvider.builder(clientId, clientSecret)...build()) | Available |
| `GithubProviderOptions` | identity.external.GithubProvider.Builder (scopes, transport) | Available |
| `OAuth2ProfileMapper` | identity.external.OAuth2ProfileMapper (functional interface) | Available |
| `OAuth2ProfileMapping` | identity.external.OAuth2ProfileMapping (record; OAuth2ProfileMapping.of(subject).withEmail(...)) | Available |
| `oauth2Provider` | identity.external.OAuth2Provider (OAuth2Provider.builder(id, displayName)...build()) | Available |
| `OAuth2ProviderOptions` | identity.external.OAuth2Provider.Builder (issuer(issuer, issParameterSupported) covers authorizationResponseIssParameterSupported; transport(HttpTransport) replaces fetch) | Available |
| `OAuth2TokenResult` | identity.external.OAuth2TokenResult (record; accessToken is a Secret) | Available |
| `discordProvider` | identity.external.OAuth2Provider.discord(clientId, clientSecret)...build() | Available |
| `DiscordProviderOptions` | the OAuth2Provider.Builder that OAuth2Provider.discord answers (scopes, transport) | Available |
| `microsoftProvider` | identity.external.MicrosoftProvider.builder(audience, clientId, clientSecret)...build() | Available |
| `MicrosoftProviderOptions` | identity.external.MicrosoftProvider.Builder | Available |
| `appleProvider` | identity.external.AppleProvider (AppleProvider.builder(AppleClientSecretOptions)...build()) | Available |
| `AppleProviderOptions` | identity.external.AppleProvider.Builder (AppleProvider.builder(clientId, AppleClientSecretFactory) replaces the clientSecret override; the lifetime is AppleClientSecretOptions.Builder.expiresIn) | Available |
| `APPLE_AUDIENCE` | identity.external.AppleClientSecret.APPLE_AUDIENCE | Available |
| `APPLE_CLIENT_SECRET_MAX_TTL_SECONDS` | identity.external.AppleClientSecret.MAX_TTL (Duration) | Available |
| `AppleClientSecretFactory` | identity.external.AppleClientSecretFactory (functional interface answering a Secret) | Available |
| `AppleClientSecretOptions` | identity.external.AppleClientSecretOptions (AppleClientSecretOptions.builder(teamId, keyId, clientId, privateKey)...build(); privateKey is a Secret) | Available |
| `createAppleClientSecretFactory` | identity.external.AppleClientSecretFactory.create(options[, renewBefore]) | Available |
| `DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS` | identity.external.AppleClientSecret.DEFAULT_TTL (Duration) | Available |
| `generateAppleClientSecret` | identity.external.AppleClientSecret.generate(options), answering a Secret | Available |

## `@udibo/oauth2/identity/mfa`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `buildOtpauthUri` | identity.Totp.otpauthUri(secret, issuer, accountName[, TotpParams]) | Available |
| `decodeTotpSecret` | identity.Totp.decodeSecret(base32) | Available |
| `GeneratedTotpSecret` | identity.GeneratedTotpSecret (exposeBytes() decodes fresh bytes, base32() is a Secret) | Available |
| `generateTotpCode` | identity.Totp.generateCode(secret or key, Instant, TotpParams) | Available |
| `GenerateTotpCodeOptions` | the Totp.generateCode arguments (TotpParams holds digits, periodSeconds, algorithm) | Available |
| `generateTotpSecret` | identity.Totp.generateSecret() | Available |
| `OtpauthUriOptions` | the Totp.otpauthUri arguments | Available |
| `TotpAlgorithm` | identity.TotpAlgorithm (enum; value() is the TypeScript name) | Available |
| `TotpVerification` | identity.TotpVerification (record; matchedStep is -1 when invalid) | Available |
| `verifyTotpCode` | identity.Totp.verify(secret or key, Secret code, Instant[, windows, TotpParams]) | Available |
| `VerifyTotpCodeOptions` | the Totp.verify arguments | Available |
| `GeneratedRecoveryCodes` | identity.GeneratedRecoveryCodes (record) | Available |
| `generateRecoveryCodes` | identity.RecoveryCodes.generate([count]) | Available |
| `GenerateRecoveryCodesOptions` | the RecoveryCodes.generate(int count) argument | Available |
| `hashRecoveryCode` | identity.RecoveryCodes.hash(Secret) | Available |
| `normalizeRecoveryCode` | identity.RecoveryCodes.normalize(code) | Available |
| `RECOVERY_CODE_LENGTH` | identity.RecoveryCodes.CODE_LENGTH | Available |
| `RecoveryCodeVerification` | the int RecoveryCodes.verify answers (the index, or -1) | Available |
| `verifyRecoveryCode` | identity.RecoveryCodes.verify(Secret code, `List<String>` hashes) | Available |
| `VerifyRecoveryCodeOptions` | the RecoveryCodes.verify arguments | Available |
| `MemoryMfaStore` | testing.MemoryMfaStore (udibo-oauth2-testing) | Available |
| `MfaEnrollmentConfirmation` | identity.MfaEnrollmentConfirmation (record) | Available |
| `MfaEnrollmentStart` | identity.MfaEnrollmentStart (record) | Available |
| `MfaEnrollmentStatus` | identity.MfaEnrollmentStatus (enum) | Available |
| `MfaService` | identity.MfaService | Available |
| `MfaServiceOptions` | identity.MfaService.builder(store) (totp, windows, recoveryCodeCount, rateLimiter, protectionMode, onEvent, clock) | Available |
| `MfaStore` | identity.MfaStore (interface; getTotp answers Optional) | Available |
| `MfaTotpOptions` | identity.TotpParams plus MfaService.Builder.windows | Available |
| `MfaTotpRecord` | identity.MfaTotpRecord (record) | Available |
| `MfaVerification` | identity.MfaVerification (sealed: Refused, TotpAccepted, RecoveryAccepted) | Available |
| `MfaVerifyFailureReason` | identity.MfaVerifyFailureReason (enum) | Available |
| `MfaVerifyOptions` | the MfaService.verify(userId, code, MfaMethod) argument | Available |
| `StartEnrollmentOptions` | the issuer and accountName arguments of identity.MfaService.startEnrollment | Available |

## `@udibo/oauth2/identity/passkeys`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `DEFAULT_PASSKEY_ALGORITHMS` | identity.PasskeyAlgorithm.DEFAULTS | Available |
| `FinishPasskeyAuthenticationOptions` | the PasskeyService.finishAuthentication arguments (relyingParty, ceremonyId, response[, identity.FinishPasskeyAuthentication record: userId, rateLimitKey]) | Available |
| `FinishPasskeyRegistrationOptions` | the PasskeyService.finishRegistration arguments (relyingParty, ceremonyId, userId, response[, name]) | Available |
| `MemoryPasskeyChallengeStore` | testing.MemoryPasskeyChallengeStore (udibo-oauth2-testing; optional java.time.Clock) | Available |
| `MemoryPasskeyStore` | testing.MemoryPasskeyStore (udibo-oauth2-testing) | Available |
| `Passkey` | identity.Passkey (final class; Passkey.builder(credentialId, userId, rpId, publicKey, createdAt), toBuilder()) | Available |
| `PASSKEY_AMR` | identity.PasskeyService.AMR | Available |
| `PasskeyAddResult` | identity.PasskeyAddResult (enum) | Available |
| `PasskeyAlgorithm` | identity.PasskeyAlgorithm (enum; value() is the COSE name, coseId(), fromCoseId(id)) | Available |
| `PasskeyAuthenticationOptions` | identity.PasskeyAuthenticationOptions (record; toJson() is the W3C JSON form) | Available |
| `PasskeyAuthenticationResponse` | identity.PasskeyAuthenticationResponse (record; fromJson(json); userHandle is sealed: ABSENT, NULL, Present) | Available |
| `PasskeyCeremony` | `identity.PasskeyCeremony<O>` (record: ceremonyId, options) | Available |
| `PasskeyChallenge` | identity.PasskeyChallenge (record) | Available |
| `PasskeyChallengeStore` | identity.PasskeyChallengeStore (interface; take answers Optional) | Available |
| `PasskeyRegistration` | identity.PasskeyRegistration (sealed: Registered, Failed) | Available |
| `PasskeyRegistrationFailureReason` | identity.PasskeyRegistrationFailureReason (enum; value() is the TypeScript string) | Available |
| `PasskeyRegistrationOptions` | identity.PasskeyRegistrationOptions (record; toJson() is the W3C JSON form) | Available |
| `PasskeyRegistrationResponse` | identity.PasskeyRegistrationResponse (record; fromJson(json)) | Available |
| `PasskeyRelyingParty` | identity.PasskeyRelyingParty (record; of(id, name, origins), withTopOrigins(list), withRelatedOrigins(list)) | Available |
| `PasskeyService` | identity.PasskeyService (PasskeyService.builder(store, challenges)...build()) | Available |
| `PasskeyServiceOptions` | identity.PasskeyService.Builder | Available |
| `PasskeyStore` | identity.PasskeyStore (interface; findPasskey answers Optional) | Available |
| `PasskeyUse` | identity.PasskeyUse (record) | Available |
| `PasskeyUser` | identity.PasskeyUser (record; of(id, name)) | Available |
| `PasskeyUserVerification` | identity.PasskeyUserVerification (enum) | Available |
| `PasskeyVerification` | identity.PasskeyVerification (sealed: Verified, Failed) | Available |
| `PasskeyVerifyFailureReason` | identity.PasskeyVerifyFailureReason (enum; value() is the TypeScript string) | Available |
| `StartPasskeyAuthenticationOptions` | the PasskeyService.startAuthentication arguments (relyingParty[, userId]) | Available |
| `StartPasskeyRegistrationOptions` | the PasskeyService.startRegistration arguments (relyingParty, user) | Available |

## `@udibo/oauth2/identity/migration`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `LegacyPasswordVerifier` | identity.LegacyPasswordVerifier (interface; canVerify(Secret phc), verify(Secret password, Secret phc)) | Available |
| `PasswordNotCheckedError` | identity.PasswordNotCheckedException | Available |
| `findLegacyVerifier` | identity.LegacyPasswords.find(verifiers, phc) | Available |
| `verifyLegacyPassword` | identity.LegacyPasswords.verify(verifiers, password, phc) | Available |
| `PhcHash` | identity.PhcHash (salt() and hash() answer copies; toString redacts them) | Available |
| `parsePhc` | identity.PhcHash.parse(phc) (`Optional<PhcHash>`) | Available |
| `Pbkdf2VerifierOptions` | the Pbkdf2Verifier(String id) constructor | Available |
| `pbkdf2Verifier` | new identity.Pbkdf2Verifier() | Available |

## `@udibo/oauth2/hono/resource-server`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `HonoResourceServerConstructor` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `HonoResourceServer` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `HonoResourceServerVariables` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `OAUTH2_CONTEXT_KEY` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |

## `@udibo/oauth2/hono/authorization-server`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `HonoAuthenticateUserFn` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `HonoHandleConsentFn` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `HonoRoutesOptions` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `HonoAuthorizeHandlerOptions` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `HonoAuthorizationServerConstructor` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `HonoAuthorizationServer` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |

## `@udibo/oauth2/hono/bff`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `BackchannelLogoutSubject` | bff.LogoutCriteria (what bff.LogoutTokenVerifier answers) | Available |
| `BffCallbackError` | bff.BffCallbackError (record; bff.OnCallbackError answers it) | Available |
| `HonoBff` | bff.Bff (framework-neutral handle* methods over oauth2.http; servlet.BffServlet, servlet.BffProxyServlet and servlet.BffProtectFilter serve it) | Available |
| `HonoBffBackchannelOptions` | bff.BackchannelLogout (verifier: bff.LogoutTokenVerifier, maxBodyBytes) | Available |
| `HonoBffCookieOptions` | bff.BffCookieOptions (cookie, httpOnly, maxAge as bff.CookieMaxAge) | Available |
| `HonoBffCsrfOptions` | bff.CsrfOptions (DEFAULTS, DISABLED) | Available |
| `HonoBffOptions` | bff.Bff.Builder (Bff.builder(client, redirectUri, sessionStore, authRequestStorage); Bff.builder(client, sessionStore, authRequestStorage) derives the redirect URI; resolveOrigin takes a bff.ResolveOrigin) | Available |
| `HonoBffPaths` | bff.BffPaths (DEFAULTS and with* methods) | Available |
| `HonoBffResourceServer` | Bff.protect(ResourceServer, HttpRequest, Scope) answering bff.Protected (Authenticated or Respond); servlet.BffProtectFilter applies it in front of routes | Available |
| `SessionCookieTooLargeError` | bff.SessionCookieTooLargeException | Available |
| `AuthRequestCookieOptions` | bff.CookieOptions (record: name, path, secure, sameSite, domain) | Available |
| `AuthRequestStorageFactory` | bff.AuthRequestStorageFactory (forRequest(CookieJar); of(storage), memory()) | Available |
| `EncryptedCookieAuthRequestStorage` | bff.EncryptedCookieAuthRequestStorage (builder(secret)...build()) | Available |
| `EncryptedCookieAuthRequestStorageOptions` | bff.EncryptedCookieAuthRequestStorage.Builder (keyContext, cookie, ttl, maxPending, clock) | Available |
| `MemoryAuthRequestStorageFactory` | bff.AuthRequestStorageFactory.memory() | Available |
| `DEFAULT_PROXY_FORWARD_HEADERS` | bff.BffProxy.DEFAULT_FORWARD_HEADERS | Available |
| `HonoBffProxyOptions` | bff.ProxyOptions (stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes); Bff.proxy(target, options) answers a bff.BffProxy | Available |
| `BackchannelLogoutStore` | bff.BackchannelLogoutStore (a SessionStore subinterface: destroyByLogout(LogoutCriteria)) | Available |
| `BoundedSessionStore` | bff.BoundedSessionStore (a SessionStore subinterface: maxAge() Duration) | Available |
| `DEFAULT_SESSION_MAX_AGE_MS` | bff.SessionStore.DEFAULT_SESSION_MAX_AGE (Duration) | Available |
| `EncryptedCookieSessionStore` | bff.EncryptedCookieSessionStore (builder(secret)...build()) | Available |
| `EncryptedCookieSessionStoreOptions` | bff.EncryptedCookieSessionStore.Builder (previousSecret, keyContext, maxAge, clock) | Available |
| `matchesLogout` | bff.LogoutCriteria.matches(SessionData) | Available |
| `MemorySessionStore` | bff.MemorySessionStore (create() or builder()) | Available |
| `MemorySessionStoreOptions` | bff.MemorySessionStore.Builder (refreshLease, refreshLockWait, clock) | Available |
| `RefreshLease` | bff.RefreshLease | Available |
| `RefreshLockStore` | bff.RefreshLockStore (a SessionStore subinterface: withRefreshLock(cookieValue, LockedRefresh)) | Available |
| `restoreSessionData` | The application's deserializer builds a SessionData | Language-specific |
| `SessionData` | bff.SessionData (record; the refresh token lives in tokens(), a ClientToken) | Available |
| `SessionStore` | bff.SessionStore | Available |
| `sessionStoreMaxAgeMs` | bff.SessionStore.maxAgeOf(store) (`Optional<Duration>`) | Available |
| `StoredSessionData` | A SessionStore persists SessionData with the application's own serializer; core has no object mapper | Language-specific |
| `storedSessionData` | The application's serializer reads the SessionData record (Secret.expose for each credential) | Language-specific |
| `supportsBackchannelLogout` | bff.SessionStore.supportsBackchannelLogout(store) | Available |

## `@udibo/oauth2/hono/bff/testing`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `CreateTestSessionOptions` | testing.TestSession (tokens, refreshToken, user, createdAt, updatedAt) with with* methods; DEFAULTS | Available |
| `createTestSession` | udibo-oauth2-testing: testing.BffTesting.createTestSession(bff, TestSession) answers the Cookie header value | Available |
| `CreateAuthenticatedTestSessionOptions` | testing.AuthenticatedTestSession (client, user, scope, accessTokenLifetime, claims); the token store is its own argument | Available |
| `createAuthenticatedTestSession` | testing.BffTesting.createAuthenticatedTestSession(bff, tokenStore, AuthenticatedTestSession) | Available |
| `forceTokenExpiry` | testing.BffTesting.forceTokenExpiry(bff, cookieHeader[, expiredAt]) | Available |
| `readTestSession` | testing.BffTesting.readTestSession(bff, cookieHeader) answers @Nullable SessionData | Available |
| `SessionStoreContractOptions` | SessionStoreContract.newStore(), destroyClearsRead() and newBoundedStore(maxAge); a lease is always passed, so there is no refreshLockNeverExpires | Available |
| `runSessionStoreContractTests` | udibo-oauth2-testing: implement testing.contract.SessionStoreContract (JUnit test interface) | Available |

## `@udibo/oauth2/hono/identity`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `HonoIdentityPaths` | identity.IdentityPaths (DEFAULTS, under(prefix) and with* methods) | Available |
| `HonoIdentityCsrfOptions` | IdentityRoutes.Builder.allowedOrigins and withoutCsrf() | Available |
| `HonoIdentityOptions` | identity.IdentityRoutes.Builder (paths, onAuthenticated, sessionUserId, allowedOrigins, withoutCsrf, maxBodyBytes) | Available |
| `honoIdentityRoutes` | identity.IdentityRoutes.builder(service)...build() (handle(path, request) over oauth2.http); servlet.IdentityServlet serves it | Available |

## `@udibo/oauth2/hono/log`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `redactedRequestTarget` | servlet.RequestLogFilter.redactedRequestTarget(url) | Available |
| `requestLogger` | servlet.RequestLogFilter (udibo-oauth2-servlet): new RequestLogFilter() logs through System.Logger; new RequestLogFilter(sink) takes a `Consumer<String>` | Language-specific |

## `@udibo/oauth2/express/bff`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `AuthRequestStorageFactory` | bff.AuthRequestStorageFactory (forRequest(CookieJar); of(storage), memory()) | Available |
| `EncryptedCookieAuthRequestStorage` | bff.EncryptedCookieAuthRequestStorage (builder(secret)...build()) | Available |
| `MemoryAuthRequestStorageFactory` | bff.AuthRequestStorageFactory.memory() | Available |
| `ExpressBffResourceServer` | Bff.protect(ResourceServer, HttpRequest, Scope) answering bff.Protected (Authenticated or Respond); servlet.BffProtectFilter applies it in front of routes | Available |
| `ExpressBffOptions` | bff.Bff.Builder (Bff.builder(client, redirectUri, sessionStore, authRequestStorage); Bff.builder(client, sessionStore, authRequestStorage) derives the redirect URI; resolveOrigin takes a bff.ResolveOrigin) | Available |
| `ExpressBff` | bff.Bff (framework-neutral handle* methods over oauth2.http; servlet.BffServlet, servlet.BffProxyServlet and servlet.BffProtectFilter serve it) | Available |
| `ExpressRequest` | jakarta.servlet.http.HttpServletRequest | Language-specific |
| `ExpressResponse` | jakarta.servlet.http.HttpServletResponse | Language-specific |
| `ExpressMiddleware` | jakarta.servlet.Filter (servlet.BffProtectFilter) | Language-specific |
| `ExpressBffCookieOptions` | bff.BffCookieOptions (cookie, httpOnly, maxAge as bff.CookieMaxAge) | Available |
| `ExpressBffPaths` | bff.BffPaths (DEFAULTS and with* methods) | Available |
| `ExpressBffCsrfOptions` | bff.CsrfOptions (DEFAULTS, DISABLED) | Available |
| `ExpressBffBackchannelOptions` | bff.BackchannelLogout (verifier: bff.LogoutTokenVerifier, maxBodyBytes) | Available |
| `BffCallbackError` | bff.BffCallbackError (record; bff.OnCallbackError answers it) | Available |
| `BackchannelLogoutSubject` | bff.LogoutCriteria (what bff.LogoutTokenVerifier answers) | Available |
| `SessionCookieTooLargeError` | bff.SessionCookieTooLargeException | Available |
| `AuthRequestCookieOptions` | bff.CookieOptions (record: name, path, secure, sameSite, domain) | Available |
| `EncryptedCookieAuthRequestStorageOptions` | bff.EncryptedCookieAuthRequestStorage.Builder (keyContext, cookie, ttl, maxPending, clock) | Available |
| `DEFAULT_PROXY_FORWARD_HEADERS` | bff.BffProxy.DEFAULT_FORWARD_HEADERS | Available |
| `ExpressBffProxyOptions` | bff.ProxyOptions (stripPrefix, forwardHeaders, retryOn401, transport, timeout, maxResponseBytes); Bff.proxy(target, options) answers a bff.BffProxy | Available |
| `BackchannelLogoutStore` | bff.BackchannelLogoutStore (a SessionStore subinterface: destroyByLogout(LogoutCriteria)) | Available |
| `BoundedSessionStore` | bff.BoundedSessionStore (a SessionStore subinterface: maxAge() Duration) | Available |
| `DEFAULT_SESSION_MAX_AGE_MS` | bff.SessionStore.DEFAULT_SESSION_MAX_AGE (Duration) | Available |
| `EncryptedCookieSessionStore` | bff.EncryptedCookieSessionStore (builder(secret)...build()) | Available |
| `EncryptedCookieSessionStoreOptions` | bff.EncryptedCookieSessionStore.Builder (previousSecret, keyContext, maxAge, clock) | Available |
| `matchesLogout` | bff.LogoutCriteria.matches(SessionData) | Available |
| `MemorySessionStore` | bff.MemorySessionStore (create() or builder()) | Available |
| `MemorySessionStoreOptions` | bff.MemorySessionStore.Builder (refreshLease, refreshLockWait, clock) | Available |
| `RefreshLease` | bff.RefreshLease | Available |
| `RefreshLockStore` | bff.RefreshLockStore (a SessionStore subinterface: withRefreshLock(cookieValue, LockedRefresh)) | Available |
| `restoreSessionData` | The application's deserializer builds a SessionData | Language-specific |
| `SessionData` | bff.SessionData (record; the refresh token lives in tokens(), a ClientToken) | Available |
| `SessionStore` | bff.SessionStore | Available |
| `sessionStoreMaxAgeMs` | bff.SessionStore.maxAgeOf(store) (`Optional<Duration>`) | Available |
| `StoredSessionData` | A SessionStore persists SessionData with the application's own serializer; core has no object mapper | Language-specific |
| `storedSessionData` | The application's serializer reads the SessionData record (Secret.expose for each credential) | Language-specific |
| `supportsBackchannelLogout` | bff.SessionStore.supportsBackchannelLogout(store) | Available |

## `@udibo/oauth2/express/resource-server`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `ExpressResourceServerConstructor` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `ExpressResourceServer` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `ExpressMiddleware` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `ExpressNextFunction` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `ExpressRequest` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `ExpressResponse` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |
| `OAUTH2_CONTEXT_KEY` | servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request | Language-specific |

## `@udibo/oauth2/express/authorization-server`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `ExpressAuthenticateUserFn` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressHandleConsentFn` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressRoutesOptions` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressAuthorizeHandlerOptions` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressAuthorizationServerConstructor` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressAuthorizationServer` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressMiddleware` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressNextFunction` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressRequest` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |
| `ExpressResponse` | servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks | Language-specific |

## `@udibo/oauth2/react`

| TypeScript export | Java API | Status |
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

| TypeScript export | Java API | Status |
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

| TypeScript export | Java API | Status |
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

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `ManualClock` | udibo-oauth2-testing: testing.ManualClock (a java.time.Clock; at(Instant), advance(Duration)) | Available |
| `MemoryAuthorizationCodeService` | udibo-oauth2-testing: testing.MemoryAuthorizationCodeService | Available |
| `MemoryAuthorizationCodeServiceOptions` | MemoryAuthorizationCodeService.create(Clock, Duration) | Available |
| `MemoryClientService` | udibo-oauth2-testing: testing.MemoryClientService | Available |
| `MemoryClientServiceOptions` | MemoryClientService.create(UserService) and register(client, secret, userId) | Available |
| `MemoryDeviceAuthorizationService` | udibo-oauth2-testing: testing.MemoryDeviceAuthorizationService | Available |
| `MemoryDeviceAuthorizationServiceOptions` | MemoryDeviceAuthorizationService.create(Clock, Duration lifetime, Duration interval) | Available |
| `MemoryTokenStore` | udibo-oauth2-testing: testing.MemoryTokenStore | Available |
| `MemoryTokenStoreOptions` | MemoryTokenStore.create(AuthorizationCodeService, Clock), or create(AuthorizationCodeService, DeviceAuthorizationService, Clock) for device codes | Available |
| `MemoryUserService` | udibo-oauth2-testing: testing.MemoryUserService | Available |
| `MemoryUserServiceOptions` | MemoryUserService.register(user, username, password) | Available |
| `MemoryUserShape` | any User whose username() is present (MemoryUserService.register takes the username) | Available |
| `createMemoryAuthorizationServer` | udibo-oauth2-testing: testing.MemoryAuthorizationServer.builder()...build() | Available |
| `CreateMemoryAuthorizationServerOptions` | MemoryAuthorizationServer.Builder (issuer, clock, endpoint, verificationUri, scopesSupported, realm, grant switches, user, client, tokenPolicy, tokenGenerator) | Available |
| `MemoryAuthorizationServerClientSeed` | MemoryAuthorizationServer.Builder.client(client, secret, ownerUserId) | Available |
| `MemoryAuthorizationServerGrants` | MemoryAuthorizationServer.Builder authorizationCode, clientCredentials, refreshToken, password and deviceCode | Available |
| `MemoryAuthorizationServerHarness` | MemoryAuthorizationServer (server(), services(), transport(), authorize, addUser, addClient) | Available |
| `MemoryAuthorizationServerUserSeed` | MemoryAuthorizationServer.Builder.user(user, password) | Available |
| `createFakeTenant` | udibo-oauth2-testing: testing.FakeTenant.builder(issuer).build() | Available |
| `FakeTenant` | testing.FakeTenant (handle(HttpRequest), transport(), issuer(), seeding methods; issueAccessToken returns Secret) | Available |
| `FakeTenantClient` | testing.FakeTenantClient (implements Client; builder(id)), with Type FIRST_PARTY/THIRD_PARTY | Available |
| `FakeTenantGrant` | testing.FakeTenantGrant record (resourceType, resourceId, subject, permissions, role) | Available |
| `FakeTenantLinkedAccount` | testing.FakeTenantLinkedAccount record | Available |
| `FakeTenantMachinePermission` | testing.FakeTenantMachinePermission enum (RESOURCE_GRANTS_READ) | Available |
| `FakeTenantMembership` | testing.FakeTenantMembership record (roles, permissions) | Available |
| `FakeTenantOptions` | FakeTenant.Builder (issuer, clock) | Available |
| `FakeTenantOrganization` | testing.FakeTenantOrganization record | Available |
| `FakeTenantOrganizationRole` | testing.FakeTenantOrganizationRole record (withName, withId, withPermissions) | Available |
| `FakeTenantSignIn` | testing.FakeTenantSignIn record | Available |
| `FakeTenantSubject` | testing.FakeTenantSubject record (Type USER/ORGANIZATION; user(id), organization(id)) | Available |
| `FakeTenantTokenRequest` | testing.FakeTenantTokenRequest record | Available |
| `FakeTenantUser` | testing.FakeTenantUser (implements User; builder(id, username)) | Available |
| `TestPasskeyAlgorithm` | identity.PasskeyAlgorithm (RS256 too) | Available |
| `TestPasskeyAuthenticateOptions` | TestPasskeyAuthenticator.AuthenticateOptions.defaults() and its setters | Available |
| `TestPasskeyAuthenticator` | udibo-oauth2-testing: testing.TestPasskeyAuthenticator | Available |
| `TestPasskeyAuthenticatorOptions` | TestPasskeyAuthenticator.builder(origin) with algorithms, userVerified, synced and countSignatures | Available |
| `TestPasskeyCredential` | TestPasskeyAuthenticator.Credential | Available |
| `TestPasskeyRegisterOptions` | TestPasskeyAuthenticator.RegisterOptions.defaults() and its setters | Available |

## `@udibo/oauth2/testing/contract`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `runUserServiceContractTests` | udibo-oauth2-testing: implement testing.contract.UserServiceContract (JUnit test interface) | Available |
| `UserServiceContractOptions` | UserServiceContract.newService(), addUser and user(int) | Available |
| `ClientServiceContractOptions` | ClientServiceContract.Fixture, client(int) and user(int) | Available |
| `runClientServiceContractTests` | udibo-oauth2-testing: implement testing.contract.ClientServiceContract (JUnit test interface) | Available |
| `ContractTokenStore` | the TokenStoreContract type bound S extends AuthorizationCodeTokenStore & RefreshTokenStore | Available |
| `runTokenStoreContractTests` | udibo-oauth2-testing: implement testing.contract.TokenStoreContract (JUnit test interface) | Available |
| `TokenStoreContractOptions` | TokenStoreContract.newStore(), client(seq), user(seq), clock(), advance(), familyId(), supportedScope(), supportedResource(), supportedRefreshResource(), revokeCodeChecksClient() and revokeCodeChecksVerifier() | Available |
| `runTokenGeneratorContractTests` | udibo-oauth2-testing: implement testing.contract.TokenGeneratorContract (JUnit test interface) | Available |
| `runTokenPolicyContractTests` | udibo-oauth2-testing: implement testing.contract.TokenPolicyContract (JUnit test interface) | Available |
| `TokenGeneratorContractOptions` | TokenGeneratorContract.newGenerator(), client() and user() | Available |
| `TokenPolicyContractOptions` | TokenPolicyContract.newPolicy(), client(), user(), supportedScope() and clock() | Available |
| `runTokenExchangeContractTests` | udibo-oauth2-testing: implement testing.contract.TokenExchangeContract (JUnit test interface) | Available |
| `TokenExchangeContractOptions` | TokenExchangeContract.newStore(), client(id), user() and clock() | Available |
| `DpopReplayStoreContractOptions` | DpopReplayStoreContract.newStore() and clock() | Available |
| `DpopTokenStorageContractOptions` | the newStore, client, user and clock methods of testing.contract.DpopTokenStorageContract | Available |
| `runDpopReplayStoreContractTests` | udibo-oauth2-testing: implement testing.contract.DpopReplayStoreContract (JUnit test interface) | Available |
| `runDpopTokenStorageContractTests` | udibo-oauth2-testing: implement testing.contract.DpopTokenStorageContract (JUnit test interface) | Available |
| `RotationTokenStore` | the TokenRotationContract type bound S extends AuthorizationCodeTokenStore & RefreshTokenStore | Available |
| `runTokenRotationContractTests` | udibo-oauth2-testing: implement testing.contract.TokenRotationContract (JUnit test interface) | Available |
| `TokenRotationBarriers` | testing.contract.TokenRotationBarriers (afterClaim throws to force a failed insert) | Available |
| `TokenRotationContractOptions` | TokenRotationContract.newStore(barriers), client(seq), user(seq), rotateAwaitsBarrier(), blockedAfter(), familyId(), clock(), openHandle(), closeHandle() and unpersistable() | Available |
| `TokenRotationContractServices` | TokenRotationContract.newStore(barriers): the suite needs only the store | Available |
| `CodeExchangeBarriers` | testing.contract.CodeExchangeBarriers (afterClaim throws to force a failed insert) | Available |
| `CodeExchangeContractOptions` | CodeExchangeContract.newServices(barriers), client(seq), user(seq), exchangeAwaitsBarrier(), blockedAfter(), revokeCodeChecksVerifier(), supportedResource(), clock(), openHandle(), closeHandle() and unpersistable() | Available |
| `CodeExchangeContractServices` | testing.contract.CodeExchangeContractServices (record) | Available |
| `runCodeExchangeContractTests` | udibo-oauth2-testing: implement testing.contract.CodeExchangeContract (JUnit test interface) | Available |
| `DeviceCodeExchangeBarriers` | udibo-oauth2-testing: testing.contract.DeviceCodeExchangeBarriers | Available |
| `DeviceCodeExchangeContractOptions` | DeviceCodeExchangeContract.newServices(barriers), client(), user(), exchangeAwaitsBarrier(), blockedAfter(), clock(), openHandle(), closeHandle() and unpersistable() | Available |
| `DeviceCodeExchangeContractServices` | udibo-oauth2-testing: testing.contract.DeviceCodeExchangeContractServices (record) | Available |
| `runDeviceCodeExchangeContractTests` | udibo-oauth2-testing: implement testing.contract.DeviceCodeExchangeContract (JUnit test interface) | Available |
| `runTokenReaderContractTests` | udibo-oauth2-testing: implement testing.contract.TokenReaderContract (JUnit test interface) | Available |
| `TokenReaderContractFixture` | TokenReaderContract.Fixture (record) | Available |
| `TokenReaderContractOptions` | TokenReaderContract.newFixture() | Available |
| `AuthorizationCodeServiceContractOptions` | AuthorizationCodeServiceContract.newService(), client(), user(), supportedResource() and supportsActor() | Available |
| `runAuthorizationCodeServiceContractTests` | udibo-oauth2-testing: implement testing.contract.AuthorizationCodeServiceContract (JUnit test interface) | Available |
| `DeviceAuthorizationServiceContractOptions` | DeviceAuthorizationServiceContract.newService(), client(), user(), otherUser() and clock() | Available |
| `runDeviceAuthorizationServiceContractTests` | udibo-oauth2-testing: implement testing.contract.DeviceAuthorizationServiceContract (JUnit test interface) | Available |
| `MfaStoreContractOptions` | testing.contract.MfaStoreContract (newStore(), userId(), otherUserId()) | Available |
| `runMfaStoreContractTests` | implement testing.contract.MfaStoreContract in a JUnit test class | Available |
| `PasskeyChallengeStoreContractOptions` | testing.contract.PasskeyChallengeStoreContract (newStore(), clock()) | Available |
| `PasskeyStoreContractOptions` | testing.contract.PasskeyStoreContract (newStore(), userId(), otherUserId(), clock()) | Available |
| `runPasskeyChallengeStoreContractTests` | implement testing.contract.PasskeyChallengeStoreContract in a JUnit test class | Available |
| `runPasskeyStoreContractTests` | implement testing.contract.PasskeyStoreContract in a JUnit test class | Available |
| `runTokenFlowStoreContractTests` | implement testing.contract.TokenFlowStoreContract in a JUnit test class | Available |
| `TokenFlowStoreContractOptions` | testing.contract.TokenFlowStoreContract (newStore(), subject(), otherSubject(), clock()) | Available |
| `OtpStoreContractOptions` | testing.contract.OtpStoreContract (newStore(), clock(), oneActiveCode()) | Available |
| `runOtpStoreContractTests` | implement testing.contract.OtpStoreContract in a JUnit test class | Available |
| `RateLimitStoreContractOptions` | testing.contract.RateLimitStoreContract (newStore(), clock(), resetAtTolerance()) | Available |
| `runRateLimitStoreContractTests` | implement testing.contract.RateLimitStoreContract in a JUnit test class | Available |
| `LockoutStoreContractOptions` | testing.contract.LockoutStoreContract (newStore(), clock()) | Available |
| `runLockoutStoreContractTests` | implement testing.contract.LockoutStoreContract in a JUnit test class | Available |
| `AuthRequestStorageContractOptions` | AuthRequestStorageContract.newStorage(), atomicTake(), clearScope(), independentHandles(), openHandle(), closeHandle() and clock() | Available |
| `runAuthRequestStorageContractTests` | udibo-oauth2-testing: implement testing.contract.AuthRequestStorageContract (JUnit test interface) | Available |
| `DiscoveryCacheContractOptions` | DiscoveryCacheContract.newCache() and coalescesLoads() | Available |
| `runDiscoveryCacheContractTests` | udibo-oauth2-testing: implement testing.contract.DiscoveryCacheContract (JUnit test interface) | Available |
| `runTenantContractTests` | udibo-oauth2-testing: implement testing.contract.TenantContract (JUnit test interface) | Available |
| `TenantContractClient` | testing.contract.TenantContractClient (record; secret is a Secret) | Available |
| `TenantContractFixture` | testing.contract.TenantContractFixture (transport() required; deregistersPermissions() gates deregisterPermission) | Available |
| `TenantContractMachineClientOptions` | testing.contract.TenantContractMachineClientOptions (record) | Available |
| `TenantContractMachinePermission` | testing.contract.TenantContractMachinePermission (enum) | Available |
| `TenantContractOptions` | testing.contract.TenantContract (tenantFixture(), one fixture per test; class @DisplayName names the suite) | Available |
| `TenantContractProfile` | testing.contract.TenantContractProfile (record) | Available |
| `TenantContractSignInOptions` | testing.contract.TenantContractSignInOptions (NEW_BROWSER, SAME_BROWSER) | Available |
| `TenantContractTokens` | testing.contract.TenantContractTokens (record of Secrets) | Available |
| `IdentityUserContractProfile` | testing.contract.IdentityUserContractProfile (record) | Available |
| `IdentityUserStoreContractFixture` | `testing.contract.IdentityUserStoreFixture<U>` | Available |
| `IdentityUserStoreContractOptions` | testing.contract.IdentityUserStoreContract (newFixture(), legacyCredentials()) | Available |
| `runIdentityUserStoreContractTests` | implement testing.contract.IdentityUserStoreContract in a JUnit test class | Available |
| `IdentitySessionContractState` | testing.contract.SessionServiceFixture.State (enum) | Available |
| `ListableSessionServiceContractFixture` | `testing.contract.SessionServiceFixture<S extends ListableSessionService>` | Available |
| `ListableSessionServiceContractOptions` | testing.contract.ListableSessionServiceContract (newFixture(), clock()) | Available |
| `RevocableSessionServiceContractFixture` | testing.contract.SessionServiceFixture (interface; State enum, dispose()) | Available |
| `RevocableSessionServiceContractOptions` | testing.contract.RevocableSessionServiceContract (newFixture(), clock()) | Available |
| `runListableSessionServiceContractTests` | implement testing.contract.ListableSessionServiceContract in a JUnit test class | Available |
| `runRevocableSessionServiceContractTests` | implement testing.contract.RevocableSessionServiceContract in a JUnit test class | Available |

## `@udibo/oauth2/crypto`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `timingSafeEqualString` | crypto.Crypto.timingSafeEqual(String, String) | Available |
| `base64urlEncode` | crypto.Crypto.base64urlEncode(byte[]) | Available |
| `base64urlDecode` | crypto.Crypto.base64urlDecode(String) | Available |
| `randomToken` | crypto.Crypto.randomToken() and randomToken(int) | Available |
| `deriveSealKey` | crypto.SealKey.derive(Secret or byte[], String) | Available |
| `seal` | crypto.Seal.seal(SealKey, byte[]) | Available |
| `unseal` | crypto.Seal.unseal(SealKey, String) (Optional) | Available |
| `sealJson` | Seal.seal over the bytes of the application's own JSON serializer; core has no object mapper | Language-specific |
| `unsealJson` | Seal.unseal, then the application's own JSON deserializer; core has no object mapper | Language-specific |
| `sha256Hash` | crypto.Crypto.sha256Hex(String) | Available |
| `toArrayBuffer` | Java passes byte[] directly | Language-specific |

## `@udibo/oauth2/clock`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `Clock` | java.time.Clock (rule 13) | Language-specific |
| `systemClock` | java.time.Clock.systemUTC() | Language-specific |
| `epochSeconds` | Expiry.epochSeconds(java.time.Clock) | Available |

## `@udibo/oauth2/url`

| TypeScript export | Java API | Status |
| --- | --- | --- |
| `DEFAULT_MAX_RETURN_TO_LENGTH` | ReturnTo.DEFAULT_MAX_LENGTH | Available |
| `SafeReturnToOptions` | ReturnTo.safe(String, String, int) (maxLength is an argument) | Available |
| `safeReturnTo` | ReturnTo.safe(String), safe(String, String) and safe(String, String, int) | Available |
| `LoginContinuationOptions` | LoginContinuationOptions (record with DEFAULTS and with* methods) | Available |
| `loginContinuation` | ReturnTo.loginContinuation(String, LoginContinuationOptions) (an endpoint the URL parser refuses starts a fresh login, as in Rust) | Available |
