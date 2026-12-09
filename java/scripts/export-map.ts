// Build the Java inventory from the same public TypeScript declarations used by
// the reference documentation and the Rust and Go export maps.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols, type PublicSymbol } from "../../typescript/scripts/_exports.ts";

// TypeScript export name to the Java API that provides it. Add an entry in the
// PR that implements it; the check below refuses names TypeScript no longer exports.
const implemented: Record<string, string> = {
  OAuth2Error: "OAuth2Exception (extends udibo-http-error's HttpException)",
  OAuth2ErrorOptions: "OAuth2Exception.Builder",
  OAuth2ErrorClass: "OAuth2Exception.builder(ErrorCode.Standard)",
  OAuth2ProblemDetailsExtensions: "OAuth2Exception.code(), description() and uri(); OAuth2Exception.Builder.extension",
  OAuth2ErrorCode: "ErrorCode (sealed: ErrorCode.Standard enum and ErrorCode.Other)",
  ErrorResponse: "OAuth2Exception.toOAuth2Json() with OAUTH2_MEDIA_TYPE",
  toOAuth2Error: "OAuth2Exception.from(Throwable)",
  isOAuth2Error: "instanceof OAuth2Exception or UpstreamOAuth2Exception",
  isLocalOAuth2Error: "instanceof OAuth2Exception",
  isUpstreamOAuth2Error: "instanceof UpstreamOAuth2Exception",
  Scope: "Scope",
  ScopeSyntaxError: "ScopeSyntaxException (extends IllegalArgumentException)",
  Secret: "Secret",
  SECRET_PLACEHOLDER: "Secret.PLACEHOLDER",
  isSecretPlaceholder: "Secret.isPlaceholder(String)",
  BasicAuth: "BasicAuth (record; pass is a Secret)",
  parseBasicAuth: "BasicAuth.parse(String)",
  tryParseBasicAuth: "BasicAuth.tryParse(String)",
  encodeBasicAuth: "BasicAuth.encode(String, Secret) and BasicAuth.encode(String, String)",
  challengeMethods: "Pkce.CHALLENGE_METHODS",
  CODE_VERIFIER_MAX_LENGTH: "Pkce.CODE_VERIFIER_MAX_LENGTH",
  CODE_VERIFIER_MIN_LENGTH: "Pkce.CODE_VERIFIER_MIN_LENGTH",
  CODE_VERIFIER_PATTERN: "Pkce.isValidCodeVerifier(String) (no regex is exported)",
  generateCodeChallenge: "Pkce.codeChallenge(Secret)",
  generateCodeVerifier: "Pkce.generateCodeVerifier() (returns a Secret)",
  generateState: "Pkce.generateState()",
  getChallengeMethod: "Pkce.challengeMethod(Map, String)",
  validateCodeChallenge: "Pkce.isValidCodeChallenge(String, String)",
  validateCodeVerifier: "Pkce.isValidCodeVerifier(String)",
  verifyCodeChallenge: "Pkce.verifyCodeChallenge(Secret, String, String) (constant time)",
  ChallengeMethod: "Pkce.ChallengeMethod",
  ChallengeMethods: "Map<String, Pkce.ChallengeMethod>",
  Client: "Client (interface; safe defaults for everything but id())",
  User: "User (interface)",
  ClientCredentials: "ClientCredentials (record; clientSecret is a Secret)",
  AccessTokenFormat: "AccessTokenFormat (enum)",
  epochSeconds: "Expiry.epochSeconds(java.time.Clock)",
  timingSafeEqualString: "crypto.Crypto.timingSafeEqual(String, String)",
  base64urlEncode: "crypto.Crypto.base64urlEncode(byte[])",
  base64urlDecode: "crypto.Crypto.base64urlDecode(String)",
  randomToken: "crypto.Crypto.randomToken() and randomToken(int)",
  sha256Hash: "crypto.Crypto.sha256Hex(String)",
  deriveSealKey: "crypto.SealKey.derive(Secret or byte[], String)",
  seal: "crypto.Seal.seal(SealKey, byte[])",
  unseal: "crypto.Seal.unseal(SealKey, String) (Optional)",
  TokenTypeHint: "TokenTypeHint (enum; TokenTypeHint.fromWire ignores unknown hints)",
  DiscoveryCache: "DiscoveryCache (interface; resolve(issuer, Loader) throws Exception)",
  DiscoveryCacheEntry: "DiscoveryEntry (record; metadata is the JSON text, Instant.MAX never expires)",
  MemoryDiscoveryCache: "MemoryDiscoveryCache",
  MemoryDiscoveryCacheOptions: "MemoryDiscoveryCache.Builder",
  DEFAULT_DISCOVERY_TTL_MS: "MemoryDiscoveryCache.DEFAULT_TTL (Duration)",
  DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES: "MemoryDiscoveryCache.DEFAULT_MAX_ENTRIES",
  PrivateNetworkRefusedError: "UpstreamOAuth2Exception (server_error) caused by HttpTransportException of kind REFUSED",
  runDiscoveryCacheContractTests: "udibo-oauth2-testing: implement testing.contract.DiscoveryCacheContract (JUnit test interface)",
  DiscoveryCacheContractOptions: "DiscoveryCacheContract.newCache() and coalescesLoads()",
  LoginOptions: "AuthorizeOptions (record with a builder; passed to DirectClient.authorize)",
  AuthorizationRedirect: "the String URL DirectClient.authorize returns; state stays in AuthRequestStorage",
  ExchangeResult: "CodeExchange (record: the ClientToken plus the values recorded at sign-in)",
  AuthorizationCallbackResult: "CodeExchange, from DirectClient.callback",
  DeviceAuthorizationResponse: "DeviceAuthorizationResponse (record; deviceCode is a Secret, expiresAt an Instant)",
  DeviceAuthorizationOptions: "the Scope argument of DirectClient.startDeviceAuthorization",
  PollDeviceTokenOptions: "the interval and expiresAt arguments of DirectClient.pollDeviceToken; DirectClient.Builder.sleeper waits",
  RefreshExchangeOptions: "the Scope argument of DirectClient.refresh",
  DpopKey: "DpopKey (ES256; generate() or fromJwk(privateJwk); thumbprint())",
  generateDpopKey: "DpopKey.generate()",
  createDpopProof: "DpopKey.proof(method, target, accessToken, nonce, clock)",
  DpopProofClaims: "the arguments of DpopKey.proof",
  AuthorizedRequest: "an http.HttpRequest passed to DirectClient.authorizeResourceRequest or sendResource",
  AuthRequestRecord: "AuthRequestRecord (record; maxAge is a Presence<Long>, createdAt an Instant)",
  AuthRequestStorage: "AuthRequestStorage (interface; methods throw Exception)",
  MemoryAuthRequestStorage: "MemoryAuthRequestStorage (clear() removes only expired records, as Go's does)",
  MemoryAuthRequestStorageOptions: "MemoryAuthRequestStorage.Builder (lifetime is AuthRequestRecord.LIFETIME)",
  runAuthRequestStorageContractTests: "udibo-oauth2-testing: implement testing.contract.AuthRequestStorageContract (JUnit test interface)",
  AuthRequestStorageContractOptions: "AuthRequestStorageContract.newStorage(), atomicTake(), clearScope(), independentHandles(), openHandle(), closeHandle() and clock()",
  OAuth2ClientEvent: "ClientEvent (sealed interface)",
  AuthenticatedEvent: "ClientEvent.Authenticated (tokens without the refresh token)",
  TokenRefreshedEvent: "ClientEvent.TokenRefreshed (tokens without the refresh token)",
  LoggedOutEvent: "ClientEvent.LoggedOut (Reason USER or INVALID_GRANT)",
  ErrorEvent: "ClientEvent.Failed",
  OAuth2ClientEventListener: "Consumer<ClientEvent> passed to ClientSession.subscribe or ClientEvents.subscribe",
  TokenBundle: "ClientToken",
  TokenStorage: "ClientCredentialStore and ClientCredentialLease (DirectClient.openSession)",
  RefreshTokenStorage: "ClientCredentialStore and ClientCredentialLease (the lease holds the whole ClientToken)",
  MemoryTokenStorage: "MemoryClientCredentialStore, or DirectClient.newSession for a session kept in memory",
  MemoryRefreshTokenStorage: "MemoryClientCredentialStore",
  DirectClient: "DirectClient (holds no user's tokens; ClientSession holds one user's)",
  DirectClientOptions: "DirectClient.Builder",
  AuthorizationServerEndpoints: "DirectClient.Builder.endpoint(name, url)",
  ExchangeOptions: "the storage, browserBinding, redirectUri and callbackUrl arguments of DirectClient.callback",
  IntrospectionResult: "Map<String, @Nullable Object> from DirectClient.introspect",
  Token: "Token<C extends Client, U extends User> (record with a builder)",
  TokenConfirmation: "TokenConfirmation (record: jkt)",
  ActorClaim: "ActorClaim (record: sub, clientId, act; at most ActorClaim.MAX_DEPTH deep)",
  AuthenticationContext: "AuthenticationContext (record: authTime as an Instant, acr, amr)",
  TokenReader: "TokenReader<C, U> (interface; getToken throws Exception, null refuses)",
  JwksTokenReader: "JwksTokenReader<C, U>",
  JwksTokenReaderOptions: "JwksTokenReader.Builder (client and user take a ClaimProjection)",
  JwtAccessTokenClaims: "Map<String, @Nullable Object> passed to a ClaimProjection",
  runTokenReaderContractTests: "udibo-oauth2-testing: implement testing.contract.TokenReaderContract (JUnit test interface)",
  TokenReaderContractFixture: "TokenReaderContract.Fixture (record)",
  TokenReaderContractOptions: "TokenReaderContract.newFixture()",
  IntrospectionTokenReader: "IntrospectionTokenReader<C, U> (over a confidential DirectClient)",
  DPOP_SIGNING_ALGORITHMS: "DpopVerifier.SIGNING_ALGORITHMS",
  MemoryDpopReplayStore: "MemoryDpopReplayStore (refuses new proofs when full rather than forgetting live ones)",
  verifyDpopProof: "DpopVerifier.verify(proof, Target); the caller reads the DPoP header",
  DpopProof: "DpopProof (record: thumbprint, publicJwk)",
  DpopProofTarget: "DpopVerifier.Target (record; the nonce requirement is the verifier's NoncePolicy)",
  DpopReplayStore: "DpopReplayStore (interface; spend throws Exception)",
  ClientService: "ClientService (interface; methods throw Exception)",
  UserService: "UserService (interface; methods throw Exception)",
  MemoryClientService: "udibo-oauth2-testing: testing.MemoryClientService",
  MemoryClientServiceOptions: "MemoryClientService.create(UserService) and register(client, secret, userId)",
  MemoryUserService: "udibo-oauth2-testing: testing.MemoryUserService",
  MemoryUserServiceOptions: "MemoryUserService.register(user, username, password)",
  runClientServiceContractTests: "udibo-oauth2-testing: implement testing.contract.ClientServiceContract (JUnit test interface)",
  ClientServiceContractOptions: "ClientServiceContract.Fixture, client(int) and user(int)",
  runUserServiceContractTests: "udibo-oauth2-testing: implement testing.contract.UserServiceContract (JUnit test interface)",
  UserServiceContractOptions: "UserServiceContract.newService(), addUser and user(int)",
  AuthorizationCode: "AuthorizationCode (record with a builder; code is a Secret)",
  AuthorizationCodeService: "AuthorizationCodeService (interface; generateCode, expiresAt, lifetime and clock have defaults)",
  AuthorizationCodeServiceDefaults: "AuthorizationCodeService default methods",
  AuthorizationCodeServiceDefaultsOptions: "AuthorizationCodeService.lifetime() and clock()",
  runAuthorizationCodeServiceContractTests: "udibo-oauth2-testing: implement testing.contract.AuthorizationCodeServiceContract (JUnit test interface)",
  MemoryAuthorizationCodeService: "udibo-oauth2-testing: testing.MemoryAuthorizationCodeService",
  MemoryAuthorizationCodeServiceOptions: "MemoryAuthorizationCodeService.create(Clock, Duration)",
  AuthorizationCodeServiceContractOptions: "AuthorizationCodeServiceContract.newService(), client(), user(), supportedResource() and supportsActor()",
  TokenStore: "TokenStore (interface; save takes a Token, saveRefreshToken a RefreshToken)",
  CodeExchange: "CodeExchangeOutcome (sealed: Exchanged, Claimed, Refused); CodeExchange already names the DirectClient callback record",
  AuthorizationCodeTokenStore: "AuthorizationCodeTokenStore (interface; exchangeCode, revokeCode)",
  RefreshTokenStore: "RefreshTokenStore (interface; rotate, hasLiveRefreshToken, isWithinReplayGrace)",
  MemoryTokenStore: "udibo-oauth2-testing: testing.MemoryTokenStore",
  MemoryTokenStoreOptions: "MemoryTokenStore.create(AuthorizationCodeService, Clock), or create(AuthorizationCodeService, DeviceAuthorizationService, Clock) for device codes",
  runTokenStoreContractTests: "udibo-oauth2-testing: implement testing.contract.TokenStoreContract (JUnit test interface)",
  TokenStoreContractOptions: "TokenStoreContract.newStore(), client(seq), user(seq), clock(), advance(), familyId(), supportedScope(), supportedResource(), supportedRefreshResource(), revokeCodeChecksClient() and revokeCodeChecksVerifier()",
  ContractTokenStore: "the TokenStoreContract type bound S extends AuthorizationCodeTokenStore & RefreshTokenStore",
  ScopeDecision: "ScopeDecision (sealed: Accept, Grant, Reject)",
  AccessTokenExtensions: "AccessTokenExtensions (record; NONE)",
  AccessTokenRequest: "AccessTokenRequest (record; of(client, user))",
  RefreshTokenRequest: "RefreshTokenRequest (record)",
  TokenGenerator: "TokenGenerator (interface; returns Secret)",
  opaqueTokenGenerator: "TokenGenerator.opaque()",
  TokenPolicy: "TokenPolicy (interface)",
  defaultTokenPolicy: "DefaultTokenPolicy.create() or DefaultTokenPolicy.builder()",
  DefaultTokenPolicyOptions: "DefaultTokenPolicy.Builder (Duration lifetimes, clock)",
  ResourcePolicy: "ResourcePolicy (functional interface)",
  ResourcePolicyContext: "ResourcePolicyContext (record)",
  runTokenPolicyContractTests: "udibo-oauth2-testing: implement testing.contract.TokenPolicyContract (JUnit test interface)",
  TokenPolicyContractOptions: "TokenPolicyContract.newPolicy(), client(), user(), supportedScope() and clock()",
  runTokenGeneratorContractTests: "udibo-oauth2-testing: implement testing.contract.TokenGeneratorContract (JUnit test interface)",
  TokenGeneratorContractOptions: "TokenGeneratorContract.newGenerator(), client() and user()",
  AuthenticatedClient: "AuthenticatedClient (record)",
  authenticateRequestClient: "ClientAuthentication.authenticateRequest(request, form, clientService)",
  ClientAuthenticationMethod: "ClientAuthenticationMethod (record; NONE, CLIENT_SECRET_BASIC, CLIENT_SECRET_POST)",
  acceptScope: "Grants.acceptScope",
  bindingExtensions: "TokenRequestBinding.extensions()",
  capAtFamilyExpiry: "Grants.capAtFamilyExpiry (returns the clamped IssuedToken; records are immutable)",
  generateToken: "Grants.generateToken (returns an unsaved IssuedToken)",
  GenerateTokenRequest: "GenerateTokenRequest (record with builder)",
  Grant: "Grant<C, U, S extends GrantServices> (interface; token answers an IssuedToken)",
  GrantOptions: "the clock and resourceIndicators methods on each grant's Builder",
  GrantServiceRequirements: "not needed: the services type S states what a grant calls, and javac checks it",
  grantServiceRequirements: "not needed: the services type S states what a grant calls, and javac checks it",
  GrantServices: "GrantServices (interface; GrantServices.of)",
  GrantSettings: "GrantSettings (record)",
  grantSettings: "new GrantSettings(allowRefreshToken, clock) or GrantSettings.of(allowRefreshToken)",
  parseScope: "Grants.parseScope",
  saveIssuedToken: "Grants.saveIssuedToken",
  TokenRequest: "TokenRequest (record: HttpRequest, Form, PrepareResponse)",
  TokenRequestBinding: "TokenRequestBinding (record; NONE)",
  ClientCredentialsGrant: "ClientCredentialsGrant",
  ClientCredentialsGrantOptions: "ClientCredentialsGrant.Builder (clock, resourceIndicators)",
  ClientCredentialsGrantServices: "GrantServices",
  RefreshTokenGrant: "RefreshTokenGrant",
  RefreshTokenGrantOptions: "RefreshTokenGrant.Builder (clock, onTokenReuse, replayGrace as a Duration, resourceIndicators)",
  RefreshTokenGrantServices: "RefreshTokenGrantServices (GrantServices with a RefreshTokenStore)",
  TokenReuseEvent: "TokenReuseEvent (record)",
  runTokenRotationContractTests: "udibo-oauth2-testing: implement testing.contract.TokenRotationContract (JUnit test interface)",
  TokenRotationBarriers: "testing.contract.TokenRotationBarriers (afterClaim throws to force a failed insert)",
  TokenRotationContractOptions: "TokenRotationContract.newStore(barriers), client(seq), user(seq), rotateAwaitsBarrier(), blockedAfter(), familyId(), clock(), openHandle(), closeHandle() and unpersistable()",
  TokenRotationContractServices: "TokenRotationContract.newStore(barriers): the suite needs only the store",
  RotationTokenStore: "the TokenRotationContract type bound S extends AuthorizationCodeTokenStore & RefreshTokenStore",
  AuthorizationCodeGrant: "AuthorizationCodeGrant",
  AuthorizationCodeGrantOptions: "AuthorizationCodeGrant.Builder (allowRefreshToken, clock, challengeMethods, requirePkce, requireClientAuthentication, resourceIndicators, onCodeReuse)",
  AuthorizationCodeGrantServices: "AuthorizationCodeGrantServices (GrantServices with an AuthorizationCodeTokenStore and an AuthorizationCodeService)",
  CodeReuseEvent: "CodeReuseEvent (record)",
  GenerateAuthorizationCodeOptions: "GenerateAuthorizationCodeRequest (record with a builder)",
  runCodeExchangeContractTests: "udibo-oauth2-testing: implement testing.contract.CodeExchangeContract (JUnit test interface)",
  CodeExchangeBarriers: "testing.contract.CodeExchangeBarriers (afterClaim throws to force a failed insert)",
  CodeExchangeContractOptions: "CodeExchangeContract.newServices(barriers), client(seq), user(seq), exchangeAwaitsBarrier(), blockedAfter(), revokeCodeChecksVerifier(), supportedResource(), clock(), openHandle(), closeHandle() and unpersistable()",
  CodeExchangeContractServices: "testing.contract.CodeExchangeContractServices (record)",
  isRedirectUriPattern: "RedirectUris.isPattern",
  checkRedirectUriPattern: "RedirectUris.checkPattern (answers null when the pattern is safe)",
  matchRedirectUri: "RedirectUris.match (answers null when nothing matches)",
  RedirectUriPatternRule: "RedirectUris.PatternRule (enum; value() is the TypeScript spelling)",
  RedirectUriPatternViolation: "RedirectUris.PatternViolation (record)",
  IsPublicSuffix: "RedirectUris.IsPublicSuffix (functional interface; no I/O, so no throws Exception)",
  isPublicSuffix: "PublicSuffixList.isPublicSuffix (pass PublicSuffixList::isPublicSuffix as a RedirectUris.IsPublicSuffix)",
  publicSuffixListInfo: "PublicSuffixList.info() (PublicSuffixList.ListInfo record)",
  UncheckedServices: "not needed: AuthorizationServer.Builder.grant(Grant<C, U, ? super S>) checks each grant's services type at compile time",
  ServedBy: "not needed: AuthorizationServer.Builder.grant(Grant<C, U, ? super S>) checks each grant's services type at compile time",
  AuthorizationServerGrants: "AuthorizationServer.Builder.grant(grant), repeated (duplicate grant types refused); AuthorizationServer.grants()",
  AuthorizationServerServices: "the S type parameter of AuthorizationServer<C, U, S extends GrantServices<C, U>>",
  AuthorizationServerContext: "AuthorizationServerContext<S> (record with builder; endpoint overrides keyed by AuthorizationServerEndpoint)",
  ResolvedEndpoints: "AuthorizationServer.resolveEndpoints(request) (Map<AuthorizationServerEndpoint, String>)",
  EndpointKey: "AuthorizationServerEndpoint (enum)",
  BUILT_IN_GRANT_TYPES: "GrantType.Standard.values()",
  isGrantType: "GrantType.isValid",
  ENDPOINT_PATHS: "AuthorizationServerEndpoint.path()",
  ENDPOINT_METHODS: "AuthorizationServerEndpoint.methods()",
  AuthorizationServerConstructor: "AuthorizationServer.builder(context) or AuthorizationServer.builder(resolver)",
  AuthorizationServerMetadata: "AuthorizationServer.metadata(context) (ordered Map<String, Object>)",
  AuthorizeAuthenticationRequest: "AuthorizeAuthenticationRequest<C> (record: authentication, client, requestedScope, redirectUri)",
  AuthenticationRequest: "AuthenticationRequest (record: prompt, maxAge, acrValues, resource, actor)",
  AuthenticationOutcome: "the authenticationContext and reauthenticated arguments of AuthenticationRequest.shortfall and satisfiedBy",
  satisfiesAuthenticationRequest: "AuthenticationRequest.satisfiedBy(context, reauthenticated, now) (shortfall gives the reason)",
  AuthenticateUserFn: "UserAuthenticator<C, U> (answers a sealed UserAuthentication: SignedIn, Denied or Reply)",
  HandleConsentFn: "ConsentHandler<C, U> (answers a sealed ConsentDecision: Approved, Declined or Reply)",
  runDpopTokenStorageContractTests: "udibo-oauth2-testing: implement testing.contract.DpopTokenStorageContract (JUnit test interface)",
  DpopTokenStorageContractOptions: "the newStore, client, user and clock methods of testing.contract.DpopTokenStorageContract",
  RotatedOutRevocationEvent: "RotatedOutRevocationEvent<C, U> (record), delivered to AuthorizationServer.Builder.onRotatedOutRevocation",
  IntrospectionResponse: "the ordered Map<String, Object> AuthorizationServer.handleIntrospectionRequest writes; IntrospectionTokenReader reads one",
  PasswordGrant: "PasswordGrant<C, U> (builder; Grant<C, U, PasswordGrantServices<C, U>>)",
  PasswordGrantOptions: "PasswordGrant.Builder (allowRefreshToken, clock)",
  PasswordGrantServices: "PasswordGrantServices (interface; PasswordGrantServices.of)",
  DeviceAuthorization: "DeviceAuthorization (record; deviceCode and userCode are Secrets, interval a Duration; builder and toBuilder)",
  DeviceAuthorizationKey: "DeviceAuthorizationKey (sealed: DeviceCode(Secret) | UserCode(Secret))",
  deviceAuthorizationKey: "DeviceAuthorizationKey.of(DeviceAuthorization)",
  DeviceAuthorizationService: "DeviceAuthorizationService (interface; lifetime, interval, clock, generateDeviceCode, generateUserCode and expiresAt have defaults)",
  MemoryDeviceAuthorizationService: "udibo-oauth2-testing: testing.MemoryDeviceAuthorizationService",
  MemoryDeviceAuthorizationServiceOptions: "MemoryDeviceAuthorizationService.create(Clock, Duration lifetime, Duration interval)",
  runDeviceAuthorizationServiceContractTests: "udibo-oauth2-testing: implement testing.contract.DeviceAuthorizationServiceContract (JUnit test interface)",
  DeviceAuthorizationServiceContractOptions: "DeviceAuthorizationServiceContract.newService(), client(), user(), otherUser() and clock()",
  DeviceAuthorizationGrant: "DeviceAuthorizationGrant (builder; initiateDeviceAuthorization and token)",
  DeviceAuthorizationGrantOptions: "DeviceAuthorizationGrant.Builder allowRefreshToken and clock",
  DeviceAuthorizationGrantServices: "DeviceAuthorizationGrantServices (GrantServices with a DeviceCodeTokenStore and a DeviceAuthorizationService)",
  DeviceCodeTokenStore: "DeviceCodeTokenStore (TokenStore with exchangeDeviceCode answering CodeExchangeOutcome)",
  runDeviceCodeExchangeContractTests: "udibo-oauth2-testing: implement testing.contract.DeviceCodeExchangeContract (JUnit test interface)",
  DeviceCodeExchangeBarriers: "udibo-oauth2-testing: testing.contract.DeviceCodeExchangeBarriers",
  DeviceCodeExchangeContractServices: "udibo-oauth2-testing: testing.contract.DeviceCodeExchangeContractServices (record)",
  DeviceCodeExchangeContractOptions: "DeviceCodeExchangeContract.newServices(barriers), client(), user(), exchangeAwaitsBarrier(), blockedAfter(), clock(), openHandle(), closeHandle() and unpersistable()",
  TokenExchangeGrant: "TokenExchangeGrant (builder; GRANT_TYPE, ACCESS_TOKEN_TYPE and PARAMETERS constants)",
  TokenExchangeContext: "TokenExchangeContext (record)",
  TokenExchangeEvent: "TokenExchangeEvent (record; issued is a boolean, error an Exception)",
  TokenExchangeGrantOptions: "TokenExchangeGrant.Builder resourceIndicators, maxActorDepth, issuer, mayAct, impersonation, allowPublicClient, onExchange, signingKeys and clock",
  TokenExchangeGrantServices: "GrantServices (the grant needs no more)",
  runTokenExchangeContractTests: "udibo-oauth2-testing: implement testing.contract.TokenExchangeContract (JUnit test interface)",
  TokenExchangeContractOptions: "TokenExchangeContract.newStore(), client(id), user() and clock()",
  SIGNING_ALGORITHMS: "SigningAlgorithm.values()",
  SigningAlgorithm: "SigningAlgorithm (enum; value() is the JOSE name, fromValue parses it)",
  DEFAULT_MAX_ACCESS_TOKEN_BYTES: "JwtTokenGenerator.DEFAULT_MAX_ACCESS_TOKEN_BYTES",
  SigningKey: "SigningKey (final class; toString names kid and alg only)",
  SigningKeyProvider: "SigningKeyProvider (interface; signingKey(@Nullable SigningAlgorithm) and publicJwks() throw Exception)",
  StaticSigningKeyProvider: "StaticSigningKeyProvider",
  RotatingSigningKeyProvider: "RotatingSigningKeyProvider",
  RotatingSigningKeyProviderOptions: "RotatingSigningKeyProvider(List current, List previous)",
  GenerateSigningKeyOptions: "SigningKey.generate(SigningAlgorithm)",
  generateSigningKey: "SigningKey.generate(SigningAlgorithm)",
  exportSigningKeyJwk: "SigningKey.exportJwk() (returns the private JWK JSON as a Secret)",
  importSigningKeyJwk: "SigningKey.fromJwk(Secret) and fromJwk(Map)",
  signJwt: "SigningKey.signJwt(Map payload, Map header)",
  verifyJwt: "SigningKey.verifyJwt(String, Map) and verifyJwt(String, Map, Clock, boolean ignoreExpiration) (Optional)",
  VerifyJwtOptions: "SigningKey.verifyJwt(String, Map, Clock, boolean ignoreExpiration)",
  jwtTokenGenerator: "JwtTokenGenerator.builder(SigningKeyProvider, String issuer)",
  JwtTokenGeneratorOptions: "JwtTokenGenerator.Builder audience, lifetime (Duration), maxTokenBytes, noMaxTokenBytes, clock and userClaims (UserClaims)",
  JwtAccessTokenClient: "Client.id(), accessTokenFormat() and accessTokenSignedResponseAlg()",
  DEFAULT_MAX_ID_TOKEN_BYTES: "AuthorizationServer.DEFAULT_MAX_ID_TOKEN_BYTES",
  EndSessionContext: "EndSessionContext<C> (record)",
  EndSessionResult: "EndSessionResult (record; NONE, of(headers, fallback) and refused(fallback))",
  EndSessionFn: "EndSessionHandler<C> (functional interface; endSession throws Exception, null means EndSessionResult.NONE)",
  checkClientTokenSizes: "ClientTokenSizes.check(Client, ClientTokenSizes.Options)",
  CheckClientTokenSizesOptions: "ClientTokenSizes.Options.builder(signingKeys, issuer): clock, withoutIdToken, idTokenClaims, accessTokenClaims, subject, audience, scope, maxIdTokenBytes, maxAccessTokenBytes",
  ClientTokenSizes: "ClientTokenSizes (record)",
  TokenSize: "ClientTokenSizes.TokenSize (record)",
  runDpopReplayStoreContractTests: "udibo-oauth2-testing: implement testing.contract.DpopReplayStoreContract (JUnit test interface)",
  DpopReplayStoreContractOptions: "DpopReplayStoreContract.newStore() and clock()",
  BEARER_TOKEN: "ResourceServer.BEARER_TOKEN (Pattern)",
  DPOP_TOKEN: "ResourceServer.DPOP_TOKEN (Pattern)",
  ResourceServer: "ResourceServer<C, U> (framework-neutral; authenticate(HttpRequest) returns the Token or throws OAuth2Exception with its challenge)",
  ResourceServerOptions: "ResourceServer.Builder",
  ResourceServerConstructor: "ResourceServer.builder(TokenReader)",
  ResourceServerServices: "the TokenReader passed to ResourceServer.builder",
  ResourceServerContext: "ResourceServer.Builder.origin; per-request services are separate ResourceServer instances",
  AuthenticatedContext: "the Token<C, U> ResourceServer.authenticate returns",
  Authorization: "Authorization (record; Authorization.of(Token) on the resource server)",
  authorizationFromClaims: "Authorization.fromClaims(Map, Scope)",
  AuthorizationInit: "the Authorization record's constructor",
  AuthorizationFailure: "AuthorizationFailure (sealed: Organization and Missing with Kind ROLE, ORG_ROLE, PERMISSION)",
  OrganizationContext: "OrganizationContext (record)",
  OrganizationMatch: "OrganizationMatch (sealed: OrganizationMatch.id and OrganizationMatch.slug)",
  OrganizationRequirement: "OrganizationRequirement (sealed: OrganizationRequirement.any and OrganizationRequirement.is)",
  RequireConditions: "RequireConditions (record with a builder); ResourceServer.authenticate(HttpRequest, RequireConditions) and ResourceServer.authorize",
  OAuth2Client: "OAuth2Client (interface); ClientSession.applicationClient returns the direct one",
  SessionState: "SessionState (record; sessionExpiresIn is a Duration)",
  SIGNED_OUT: "SessionState.SIGNED_OUT",
  UserInfoClaims: "Map<String, Object> (verified ID token claims or DirectClient.userInfo)",
  BaseLoginOptions: "the returnTo argument of OAuth2Client.login",
  BaseOptions: "DirectClient.Builder.transport",
  LoginRedirect: "the String OAuth2Client.login returns",
  LogoutOptions: "the returnTo argument of OAuth2Client.logout",
  LogoutRedirect: "the String (or null) OAuth2Client.logout returns",
  checkPermissions: "PermissionChecker.check(Secret accessToken, List<String> permissions, CheckResource resource)",
  CheckPermissionsOptions: "PermissionChecker.builder(endpoint) (transport, timeout) and the arguments of PermissionChecker.check",
  CheckPermissionsResult: "CheckPermissionsResult (record; allowed(String))",
  CheckResource: "CheckResource (record)",
  CombinedTokenReader: "CombinedTokenReader<C, U>",
  CombinedTokenReaderOptions: "the CombinedTokenReader constructor arguments",
  IntrospectionTokenReaderOptions: "IntrospectionTokenReader.Builder (timeouts and limits come from the DirectClient)",
  // udibo-oauth2-identity (com.udibo.oauth2.identity)
  classifyIdentifier: "identity.Identifiers.classify(identifier)",
  createIdentifierResolver: "identity.IdentifierResolver.builder().email(..).username(..).phone(..).build(); resolve(identifier) returns Optional<U>",
  IdentifierKind: "identity.IdentifierKind (enum EMAIL, USERNAME, PHONE)",
  IdentifierLookups: "identity.UserLookup<U> per kind, set on IdentifierResolver.Builder",
  IdentityError: "identity.IdentityException (checked; code(), status(), retryAfter())",
  IdentityErrorCode: "identity.IdentityErrorCode (enum; value() is the wire form)",
  IdentityErrorOptions: "the IdentityException constructor arguments (retryAfter is a Duration, cause a Throwable)",
  IdentityErrorStatus: "the int IdentityErrorCode.status() returns",
  identityErrorStatus: "IdentityErrorCode.status()",
  isIdentityError: "instanceof IdentityException",
  DEFAULT_PBKDF2_ITERATIONS: "identity.Passwords.DEFAULT_PBKDF2_ITERATIONS",
  LEGACY_PBKDF2_ITERATIONS: "identity.Passwords.LEGACY_PBKDF2_ITERATIONS",
  PBKDF2_SHA256: "identity.Passwords.PBKDF2_SHA256",
  generateSalt: "identity.Passwords.generateSalt() / generateSalt(int)",
  hashPassword: "identity.Passwords.hashPassword(Secret password, String salt, int iterations) (Secret hex digest)",
  verifyPassword: "identity.Passwords.verifyPassword(Secret password, String salt, Secret hash, int iterations)",
  PasswordHashParams: "identity.PasswordHashParams (record)",
  PasswordCredential: "identity.PasswordCredential (record; hash and salt are Secret)",
  PasswordHasher: "identity.PasswordHasher (interface; hash, verify, needsRehash)",
  PasswordIdentityService: "identity.PasswordIdentityService",
  PasswordIdentityServiceOptions: "the PasswordIdentityService(int iterations) constructor",
  PasswordPolicy: "identity.PasswordPolicy.builder() (minLength, maxLength, validator(PasswordValidator))",
  PasswordPolicyResult: "identity.PasswordPolicy.Result (record; ok(), issues())",
  checkPasswordPolicy: "PasswordPolicy.check(Secret password)",
  assertPasswordPolicy: "PasswordPolicy.enforce(Secret password) (throws IdentityException weak_password)",
  LegacyPasswordVerifier: "identity.LegacyPasswordVerifier (interface; canVerify(Secret phc), verify(Secret password, Secret phc))",
  PasswordNotCheckedError: "identity.PasswordNotCheckedException",
  findLegacyVerifier: "identity.LegacyPasswords.find(verifiers, phc)",
  verifyLegacyPassword: "identity.LegacyPasswords.verify(verifiers, password, phc)",
  PhcHash: "identity.PhcHash (salt() and hash() answer copies; toString redacts them)",
  parsePhc: "identity.PhcHash.parse(phc) (Optional<PhcHash>)",
  Pbkdf2VerifierOptions: "the Pbkdf2Verifier(String id) constructor",
  pbkdf2Verifier: "new identity.Pbkdf2Verifier()",
  LockoutRecord: "identity.LockoutRecord (record; lockedUntil is a nullable Instant)",
  LockoutStore: "identity.LockoutStore (interface; lock(userId, failures, lockedUntil, now) answers the end in force or null)",
  AccountLockoutOptions: "identity.DefaultAccountLockout.builder(store) (maxAttempts, lockDuration, clock)",
  LockoutFailureResult: "identity.LockoutAttempt (record)",
  LockoutStatus: "identity.LockoutStatus (record)",
  AccountLockout: "identity.AccountLockout (interface)",
  DefaultAccountLockout: "identity.DefaultAccountLockout",
  MemoryLockoutStoreOptions: "the MemoryLockoutStore(Duration ttl, int maxEntries, Clock clock) constructor",
  MemoryLockoutStore: "testing.MemoryLockoutStore (udibo-oauth2-testing)",
  LockoutStoreContractOptions: "testing.contract.LockoutStoreContract (newStore(), clock())",
  runLockoutStoreContractTests: "implement testing.contract.LockoutStoreContract in a JUnit test class",
};

// Exports that have no Java counterpart by design (plan udibo/oauth2#724, "What
// the port leaves out"), with the reason.
const languageSpecific: Record<string, string> = {
  SecretInput: "Java overloads take String or Secret where TypeScript takes either",
  OAuth2Types: "Type parameters TClient extends Client and TUser extends User (rule 5)",
  Clock: "java.time.Clock (rule 13)",
  systemClock: "java.time.Clock.systemUTC()",
  toArrayBuffer: "Java passes byte[] directly",
  sealJson: "Seal.seal over the bytes of the application's own JSON serializer; core has no object mapper",
  unsealJson: "Seal.unseal, then the application's own JSON deserializer; core has no object mapper",
  StoredTokenBundle: "A ClientCredentialStore persists ClientToken with the application's own serializer; core has no object mapper",
  storedTokenBundle: "The application's serializer reads the ClientToken record (Secret.expose for each credential)",
  restoreTokenBundle: "The application's deserializer builds a ClientToken",
  StoredAuthRequestRecord: "An AuthRequestStorage persists AuthRequestRecord with the application's own serializer; core has no object mapper",
  storedAuthRequestRecord: "The application's serializer reads the AuthRequestRecord record",
  restoreAuthRequestRecord: "The application's deserializer builds an AuthRequestRecord",
};

function issue(n: number): string {
  return `[#${n}](https://github.com/udibo/oauth2/issues/${n})`;
}

function disposition({ name, file, specifier }: PublicSymbol): [string, string] {
  if (specifier.includes("/react")) return ["Browser UI", "TypeScript"];
  if (Object.hasOwn(implemented, name)) return [implemented[name]!, "Available"];
  if (Object.hasOwn(languageSpecific, name)) return [languageSpecific[name]!, "Language-specific"];
  if (file === "errors.ts" && name.endsWith("Error")) {
    return ["OAuth2Exception.builder(ErrorCode.Standard.<code>)", "Available"];
  }
  if (/^(IndexedDB|SessionStorage|LocalStorage|Browser)/.test(name) && file.startsWith("client/")) {
    return ["Browser API", "TypeScript"];
  }
  if (specifier.includes("/hono/bff")) return ["Pending", issue(748)];
  if (specifier.includes("/hono/identity")) return ["Pending", issue(745)];
  if (specifier.includes("/resource-server")) {
    // Java has no Hono or Express; the servlet filter is the framework adapter.
    return ["servlet.OAuth2Filter (udibo-oauth2-servlet): OAuth2Filter.token and OAuth2Filter.authorization read the request", "Language-specific"];
  }
  if (specifier.includes("/authorization-server")) {
    // Java has no Hono or Express; the servlet serves every endpoint at its default path.
    return ["servlet.AuthorizationServerServlet (udibo-oauth2-servlet): new AuthorizationServerServlet(server, authenticateUser, handleConsent); UserAuthenticator and ConsentHandler are the hooks", "Language-specific"];
  }
  if (/\/(hono|express)\/log$/.test(specifier)) {
    if (name === "redactedRequestTarget") return ["servlet.RequestLogFilter.redactedRequestTarget(url)", "Available"];
    if (name === "requestLogger") {
      return ["servlet.RequestLogFilter (udibo-oauth2-servlet): new RequestLogFilter() logs through System.Logger; new RequestLogFilter(sink) takes a Consumer<String>", "Language-specific"];
    }
  }
  if (specifier.includes("/express/") || specifier.includes("/hono/")) return ["Pending", issue(744)];
  if (specifier.includes("/testing/contract")) return ["Pending", issue(737)];
  if (specifier.includes("/identity/passkeys")) return ["Pending", issue(746)];
  if (specifier.includes("/identity/external")) return ["Pending", issue(747)];
  if (specifier.includes("/identity")) return ["Pending", issue(745)];
  if (/^Bff/.test(name) || name === "VerifyIssuerOptions") return ["Pending", issue(748)];
  if (/^(AuthorizationServer|AuthorizationCode)/.test(name)) return ["Pending", issue(742)];
  if (specifier.includes("/client")) return ["Pending", issue(738)];
  if (specifier.endsWith("/crypto")) return ["Pending", issue(733)];
  if (file.includes("/grants/")) return ["Pending", issue(742)];
  if (file.startsWith("server/services/")) return ["Pending", issue(737)];
  if (file.startsWith("server/")) return ["Pending", issue(742)];
  if (specifier.includes("/testing")) return ["Pending", issue(750)];
  return ["Pending", issue(731)];
}

const root = fileURLToPath(new URL("../../typescript/", import.meta.url));
const symbols = publicSymbols(root);
const names = new Set(symbols.map((s) => s.name));
for (const name of [...Object.keys(implemented), ...Object.keys(languageSpecific)]) {
  if (!names.has(name)) throw new Error(`Java mapping refers to an unknown TypeScript export: ${name}`);
}
const lines = [
  "# TypeScript to Java export map", "",
  `This inventory covers ${symbols.length} public TypeScript exports, grouped by import path. Java names are ` +
    "in the `com.udibo.oauth2` module unless another package or artifact is named. " +
    "Browser components use the TypeScript implementation. A Pending row names the issue that ports it.", "",
  "Regenerate from the repository with `node java/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints.", "",
];
for (const entry of new Set(symbols.map((s) => s.specifier))) {
  lines.push(`## \`${entry}\``, "", "| TypeScript export | Java API | Status |", "| --- | --- | --- |");
  for (const symbol of symbols.filter((s) => s.specifier === entry)) {
    const [target, status] = disposition(symbol);
    lines.push(`| \`${symbol.name}\` | ${target} | ${status} |`);
  }
  lines.push("");
}
const target = new URL("../EXPORTS.md", import.meta.url);
const output = lines.join("\n");
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== output) {
    process.stderr.write("Java export inventory is stale. Run node java/scripts/export-map.ts.\n");
    process.exitCode = 1;
  }
} else {
  writeFileSync(target, output);
}
