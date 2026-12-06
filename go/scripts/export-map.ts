// Build the Go inventory from the same public TypeScript declarations used by
// the reference documentation and the Rust export map.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols, type PublicSymbol } from "../../typescript/scripts/_exports.ts";

// Go contract runners take fixture factories and explicit services directly.
// The TypeScript options records group those same inputs in object properties.
const contractInputs: Record<string, string> = {
  UserServiceContractOptions: "arguments to contracttest.Users",
  ClientServiceContractOptions: "arguments to contracttest.ClientAuthentication and ClientOwners",
  ContractTokenStore: "contracttest.FamilyStore",
  TokenStoreContractOptions: "fixture factory passed to contracttest.TokenPersistence",
  TokenGeneratorContractOptions: "arguments to contracttest.TokenGenerator",
  TokenPolicyContractOptions: "arguments to contracttest.TokenPolicy",
  TokenExchangeContractOptions: "fixture factory passed to contracttest.Delegation",
  DpopReplayStoreContractOptions: "fixture factory passed to contracttest.DPoPReplayStore",
  DpopTokenStorageContractOptions: "fixture factory passed to contracttest.DPoPTokenStorage",
  RotationTokenStore: "RefreshTokenStore",
  TokenRotationBarriers: "contracttest.HeldClaimFixture.HoldNextInsert",
  TokenRotationContractOptions: "fixture factories passed to contracttest.RefreshRotation, TokenPersistence and HeldClaims",
  TokenRotationContractServices: "contracttest.HeldClaimFixture and RefreshTokenStore",
  CodeExchangeBarriers: "contracttest.HeldClaimFixture.HoldNextInsert",
  CodeExchangeContractOptions: "fixture factories passed to contracttest.CodeExchange, CodeClaims and HeldClaims",
  CodeExchangeContractServices: "contracttest.ExchangeStore and GrantSubject",
  DeviceCodeExchangeBarriers: "contracttest.HeldClaimFixture.HoldNextInsert",
  DeviceCodeExchangeContractOptions: "fixture factories passed to contracttest.CodeExchange, CodeClaims and HeldClaims",
  DeviceCodeExchangeContractServices: "contracttest.ExchangeStore and GrantSubject",
  TokenReaderContractFixture: "reader, expected token and rejected token passed to contracttest.TokenReader",
  TokenReaderContractOptions: "arguments to contracttest.TokenReader",
  AuthorizationCodeServiceContractOptions: "fixture factory passed to contracttest.AuthorizationCodes",
  DeviceAuthorizationServiceContractOptions: "fixture factory passed to contracttest.DeviceAuthorizations",
  MfaStoreContractOptions: "fixture factory passed to contracttest.MFA",
  PasskeyChallengeStoreContractOptions: "fixture factory passed to contracttest.Passkeys",
  PasskeyStoreContractOptions: "fixture factory passed to contracttest.Passkeys",
  TokenFlowStoreContractOptions: "fixture factory passed to contracttest.TokenFlows",
  OtpStoreContractOptions: "fixture factories passed to contracttest.EmailCodes and SingleActiveEmailCodes",
  RateLimitStoreContractOptions: "fixture factory passed to contracttest.RateLimits",
  LockoutStoreContractOptions: "fixture factory passed to contracttest.Lockouts",
  AuthRequestStorageContractOptions: "fixture factories passed to contracttest.AuthRequests, PrivateAuthRequests and IndependentAuthRequests",
  DiscoveryCacheContractOptions: "fixture factory passed to contracttest.DiscoveryCache",
  SessionStoreContractOptions: "fixture factory passed to contracttest.BFFSessions",
  ListableSessionServiceContractFixture: "contracttest.BFFSessionStore and an injected clock",
  ListableSessionServiceContractOptions: "fixture factory passed to contracttest.BFFSessions",
  RevocableSessionServiceContractFixture: "contracttest.BFFSessionStore and an injected clock",
  RevocableSessionServiceContractOptions: "fixture factory passed to contracttest.BFFSessions",
};

const implemented: Record<string, string> = {
  DEFAULT_MAX_RETURN_TO_LENGTH: "bff.DefaultMaxReturnToLength", SafeReturnToOptions: "bff.ReturnToOptions",
  safeReturnTo: "bff.SafeReturnTo", LoginContinuationOptions: "bff.LoginContinuationOptions", loginContinuation: "bff.LoginContinuation",
  EndSessionContext: "LogoutRequest and *http.Request", EndSessionResult: "LogoutResult", EndSessionFn: "EndSessionHandler",
  AccessTokenExtensions: "AccessTokenRequest.Actor and Confirmation", RefreshTokenRequest: "GrantSubject",
  AuthorizationCodeServiceDefaults: "AuthorizationCodeIssuer", authorizationCodeServiceDefaults: "NewAuthorizationCodeIssuer",
  AuthorizationCodeServiceDefaultsOptions: "clock and lifetime passed to NewAuthorizationCodeIssuer",
  AuthorizationCodeService: "AuthorizationCodeStore and AuthorizationCodeGrant.IssueCode", DeviceAuthorizationService: "DeviceAuthorizationStore and DeviceCodeGrant",
  MemoryTokenStore: "MemoryTokenStore", MemoryAuthorizationCodeService: "MemoryTokenStore and AuthorizationCodeGrant.IssueCode",
  MemoryDeviceAuthorizationService: "MemoryTokenStore and DeviceCodeGrant", RefreshToken: "Token with RefreshCredential",
  runTokenStoreContractTests: "contracttest.TokenPersistence (bound client and verifier)", runTokenRotationContractTests: "contracttest.TokenPersistence, RefreshRotation and HeldClaims",
  CreateTestSessionOptions: "bff.Session", createTestSession: "bff.TestSessions.Create",
  CreateAuthenticatedTestSessionOptions: "bff.AuthenticatedSessionOptions", createAuthenticatedTestSession: "bff.TestSessions.CreateAuthenticated",
  forceTokenExpiry: "bff.TestSessions.ForceTokenExpiry", readTestSession: "bff.TestSessions.Read",
  ...contractInputs,
  AuthorizationServerGrants: "typed grant fields and Extras on AuthorizationServerOptions",
  AuthorizationServerServices: "ServerServices",
  AuthorizationServerConstructor: "NewAuthorizationServer and AuthorizationServerResolver",
  ServedBy: "typed grant service fields validated by NewAuthorizationServer",
  UncheckedServices: "ServerServices with construction-time validation",
  ManualClock: "oauthtest.ManualClock",
  signJwt:"SigningKeys.SignJWT", verifyJwt:"VerifyJWT", VerifyJwtOptions:"JWTVerificationOptions; AuthorizationServer end-session handler for expired logout hints",
  AccessTokenFormat:"RegisteredClient.AccessTokenFormat", ClientCredentials:"DirectClientOptions.ClientID and ClientSecret",
  IntrospectionResponse:"map[string]json.RawMessage returned by DirectClient.Introspect", OAuth2Types:"Client and User interfaces with application-defined concrete models",
  ScopeSyntaxError:"*Error with code invalid_scope", OAuth2ErrorClass:"NewError and *Error", OAuth2ProblemDetailsExtensions:"ErrorOptions.Extensions",
  AuthorizeParameters:"url.Values on the authorization request", AuthorizationServerMetadata:"map[string]json.RawMessage returned by DirectClient.Discover",
  ErrorResponse:"Error.Write with OAuthFormat", OAuth2ErrorCode:"ErrorOptions.Code and Error.Code", BasicAuth:"name, password and validity returned by ParseBasicAuth",
  timingSafeEqualString:"crypto/subtle.ConstantTimeCompare on []byte", base64urlEncode:"encoding/base64.RawURLEncoding.EncodeToString",
  base64urlDecode:"oauthcrypto.DecodeBase64URL", randomToken:"oauthcrypto.RandomToken", sealJson:"oauthcrypto.SealKey.SealJSON", unsealJson:"oauthcrypto.SealKey.OpenJSON",
  sha256Hash:"crypto/sha256.Sum256 and encoding/hex.EncodeToString", toArrayBuffer:"[]byte",
  BEARER_TOKEN: "ParseBearerHeader", DPOP_TOKEN: "ParseDPoPHeader",
  ResourceServerServices: "ResourceContext.Tokens", ResourceServerContext: "ResourceContext",
  ResourceServerConstructor: "NewResourceHandler", JwtAccessTokenClaims: "Token.Claims (map[string]json.RawMessage)",
  CodeReuseEvent: "CodeReuseEvent", TokenReuseEvent: "RefreshFamilyEvent",
  RotatedOutRevocationEvent: "RefreshFamilyEvent", TokenExchangeEvent: "TokenExchangeEvent",
  SIGNING_ALGORITHMS: "SigningAlgorithms", SigningAlgorithm: "JOSE algorithm string", SigningKey: "jose.JSONWebKey",
  generateSigningKey: "GenerateSigningKey", GenerateSigningKeyOptions: "algorithm argument to GenerateSigningKey",
  exportSigningKeyJwk: "json.Marshal on the private jose.JSONWebKey", importSigningKeyJwk: "ImportSigningKey",
  StaticSigningKeyProvider: "NewSigningKeys", RotatingSigningKeyProvider: "NewRotatingSigningKeys",
  DEFAULT_MAX_ID_TOKEN_BYTES: "DefaultMaxIDTokenBytes", DEFAULT_MAX_ACCESS_TOKEN_BYTES: "DefaultMaxAccessTokenBytes",
  checkClientTokenSizes: "CheckClientTokenSizes", CheckClientTokenSizesOptions: "TokenSizeOptions", ClientTokenSizes: "ClientTokenSizes", TokenSize: "TokenSize",
  RotatingSigningKeyProviderOptions: "current and previous arguments to NewRotatingSigningKeys",
  MemoryUserShape: "User and oauthtest.UserFixture.Username",
  MemoryAuthorizationServerClientSeed: "oauthtest.ClientFixture", MemoryAuthorizationServerUserSeed: "oauthtest.UserFixture",
  MemoryAuthorizationServerGrants: "oauthtest.ServerOptions.Grants", MemoryAuthorizationServerHarness: "oauthtest.Server",
  BffClient: "bff.Client", BffClientOptions: "bff.ClientOptions", BffEndpoints: "bff.Paths and ClientOptions.Origin",
  BaseOptions: "HTTPClient field on DirectClientOptions and bff.ClientOptions",
  BaseLoginOptions: "returnTo argument to bff.Client.LoginURL", LoginRedirect: "URL returned by bff.Client.LoginURL or ClientSession.Authorize",
  LogoutOptions: "returnTo argument to bff.Client.Logout", LogoutRedirect: "URL returned by bff.Client.Logout or DirectClient.EndSessionURL",
  SessionState: "bff.SessionState", SIGNED_OUT: "zero bff.SessionState", UserInfoClaims: "map[string]json.RawMessage",
  HonoBffPaths: "bff.Paths", HonoBffCsrfOptions: "bff.CSRFOptions with origin checks",
  AuthorizationCallbackResult: "ClientExchange from DirectClient.CallbackStoredResult",
  ExchangeOptions: "storage, browser binding and redirect parameters to DirectClient.CallbackStoredResult",
  RefreshExchangeOptions: "scope and refresh credential passed to DirectClient.RefreshResult",
  ExchangeResult: "ClientExchange", IntrospectionResult: "map[string]json.RawMessage from DirectClient.Introspect",
  AuthorizedRequest: "*http.Request", DpopProofClaims: "method, target, access and nonce passed to DPoPKey.Proof",
  DEFAULT_DISCOVERY_TTL_MS: "DefaultDiscoveryTTL", DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES: "DefaultDiscoveryCacheMaxEntries",
  createMemoryAuthorizationServer: "oauthtest.NewServer", CreateMemoryAuthorizationServerOptions: "oauthtest.ServerOptions",
  localAuthServerFetch: "oauthtest.Server.HTTPClient or net/http/httptest with AuthorizationServer",
  MemoryTokenStoreOptions: "clock and ModelLookup passed to NewMemoryTokenStore",
  MemoryAuthorizationCodeServiceOptions: "clock and ModelLookup passed to NewMemoryTokenStore",
  MemoryDeviceAuthorizationServiceOptions: "clock and ModelLookup passed to NewMemoryTokenStore",
  githubProvider: "external.NewGitHubProvider", GithubProviderOptions: "external.GitHubOptions",
  appleProvider: "external.NewAppleProvider", AppleProviderOptions: "external.AppleOptions",
  APPLE_AUDIENCE: "external.AppleAudience", APPLE_CLIENT_SECRET_MAX_TTL_SECONDS: "external.MaxAppleClientSecretLifetime", DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS: "external.DefaultAppleClientSecretLifetime",
  generateAppleClientSecret: "external.GenerateAppleClientSecret", createAppleClientSecretFactory: "external.NewAppleClientSecretFactory",
  AppleClientSecretFactory: "external.AppleClientSecretFactory", AppleClientSecretOptions: "external.AppleClientSecretOptions",
  oauth2Provider: "external.NewOAuth2Provider", OAuth2ProviderOptions: "external.OAuth2Options", OAuth2ProfileMapper: "external.ProfileMapper",
  OAuth2ProfileMapping: "external.Profile", OAuth2TokenResult: "external.TokenResult", discordProvider: "external.NewDiscordProvider", DiscordProviderOptions: "external.DiscordOptions",
  oidcProvider: "external.NewOIDCProvider", OidcProviderOptions: "external.OIDCOptions", AzpPolicy: "external.OIDCOptions.AllowCrossClientIdentity",
  googleProvider: "external.NewGoogleProvider", GoogleProviderOptions: "external.GoogleOptions",
  ExternalAuthError: "external.Error", ExternalAuthErrorCode: "external.ErrorCode", isExternalAuthError: "errors.As with *external.Error",
  ExternalAuthorizationUrlInput: "external.AuthorizationInput", ExternalAuthTransient: "external.Transient",
  ExternalProfile: "external.Profile", ExternalProfileInput: "external.ProfileInput", ExternalProvider: "external.Provider",
  DEFAULT_MAX_TRANSIENT_AGE_MS: "external.DefaultMaxTransientAge", ExternalAuthFinishInput: "external.Flow.Finish arguments",
  ExternalAuthFlow: "external.Flow", ExternalAuthFlowOptions: "external.Options", ExternalAuthStartInput: "external.StartOptions", ExternalAuthStartResult: "external.StartResult",
  checkPermissions:"CheckPermissions", CheckPermissionsOptions:"PermissionCheck", CheckPermissionsResult:"PermissionCheckResult", CheckResource:"CheckResource",
  Authorization: "Authorization", authorizationFromClaims: "AuthorizationFromClaims", AuthorizationInit: "Authorization fields",
  AuthorizationFailure: "AuthorizationFailure", OrganizationContext: "OrganizationContext", OrganizationMatch: "OrganizationID and OrganizationSlug",
  OrganizationRequirement: "OrganizationRequirement", RequireConditions: "RequireConditions",
  DeviceAuthorizationOptions: "Scope argument to DirectClient.StartDeviceAuthorization", DeviceAuthorizationResponse: "DeviceAuthorizationResponse", PollDeviceTokenOptions: "PollDeviceTokenOptions",
  CODE_VERIFIER_MAX_LENGTH: "MaxVerifierLength", CODE_VERIFIER_MIN_LENGTH: "MinVerifierLength", CODE_VERIFIER_PATTERN: "ValidVerifier (includes length validation)",
  challengeMethods: "ChallengeMethods (S256 built in)", ChallengeMethods: "ChallengeMethods", ChallengeMethod: "ChallengeMethod", getChallengeMethod: "ChallengeMethods.Lookup",
  validateCodeChallenge: "ValidCodeChallenge", verifyCodeChallenge: "VerifyCodeChallenge",
  AuthRequestRecord: "AuthRequestRecord", AuthRequestStorage: "AuthRequestStorage",
  MemoryAuthRequestStorage: "MemoryAuthRequestStorage", MemoryAuthRequestStorageOptions: "NewMemoryAuthRequestStorage parameters",
  runAuthRequestStorageContractTests: "contracttest.AuthRequests, PrivateAuthRequests and IndependentAuthRequests",
  checkRedirectUriPattern: "CheckRedirectURIPattern", isRedirectUriPattern: "IsRedirectURIPattern",
  RedirectUriPatternRule: "RedirectPatternRule", RedirectUriPatternViolation: "RedirectPatternViolation", IsPublicSuffix: "func(string) bool",
  matchRedirectUri:"MatchRedirectURI", isPublicSuffix:"IsPublicSuffix",
  DEFAULT_PBKDF2_ITERATIONS: "identity.DefaultPasswordIterations", PBKDF2_SHA256: "identity.PBKDF2SHA256",
  createSignInLinkBinding: "identity.NewSignInLinkBinding", SignInLinkBinding: "identity.SignInLinkBinding",
  verifySignInLinkBinding: "identity.VerifySignInLinkBinding", SIGN_IN_LINK_BINDING_PARAM: "identity.SignInLinkBindingParam",
  buildTokenUrl: "identity.TokenURL", buildResetUrl: "identity.TokenURL with /reset-password", buildSignInUrl: "identity.TokenURL with /signin-link",
  buildUnlockUrl: "identity.TokenURL with /unlock-account", buildVerificationUrl: "identity.TokenURL with /verify-email",
  DeliveryMessage: "identity.DeliveryMessage", DeliveryHook: "identity.MailOptions.Deliver", DeliveryHooks: "identity.MailOptions.Deliver and DeliverCode",
  CodeDeliveryMessage: "identity.CodeDeliveryMessage", CodeDeliveryHook: "identity.MailOptions.DeliverCode",
  ConsumeSignInLinkOptions: "identity.ConsumeSignInLinkOptions", ConsumeSignInLinkResult: "identity.LinkResult", UnlockAccountResult: "identity.LinkResult",
  VerifySignInCodeResult: "user ID returned by identity.Service.VerifySignInCode", VerifyEmailInput: "identity.Service.VerifyEmail arguments",
  ResolvedToken: "identity.TokenFlowRecord", TokenPurpose: "identity.Purpose* constants",
  classifyIdentifier: "identity.ClassifyIdentifier", IdentifierKind: "identity.IdentifierKind", IdentifierLookups: "identity.IdentifierLookups", createIdentifierResolver: "identity.IdentifierLookups.Resolve",
  BreachedPasswordOptions: "identity.BreachedPasswordOptions", breachedPasswordValidator: "identity.NewBreachedPasswordValidator",
  CaptchaOutcome: "identity.CaptchaOutcome", CaptchaProvider: "identity.CaptchaProvider", CaptchaVerifyContext: "identity.CaptchaContext",
  CaptchaVerifyResult: "identity.CaptchaResult", verifyCaptcha: "identity.VerifyCaptcha", VerifyCaptchaOptions: "identity.CaptchaOptions",
  isRecentlyAuthenticated: "identity.RecentlyAuthenticated", supportsSessionListing: "Go type assertion to identity.ListableSessions",
  hashPassword: "oauthcrypto.PasswordHash (raw digest)", verifyPassword: "identity.PasswordHasher.Verify with credential parameters",
  PasswordPolicy: "identity.PasswordPolicy", PasswordPolicyResult: "issue strings returned by identity.PasswordPolicy.Check",
  checkPasswordPolicy: "identity.PasswordPolicy.Check", assertPasswordPolicy: "identity.PasswordPolicy.Require",
  PasswordHasherLike: "identity.CredentialHasher", PasswordIdentityServiceOptions: "identity.PasswordHasher fields",
  LegacyPasswordVerifier: "identity.LegacyPasswordVerifier", findLegacyVerifier: "identity.FindLegacyVerifier",
  verifyLegacyPassword: "identity.VerifyLegacyPassword", PasswordNotCheckedError: "identity.ErrPasswordNotChecked",
  pbkdf2Verifier: "identity.PBKDF2Verifier", Pbkdf2VerifierOptions: "identity.PBKDF2Verifier.Name",
  LEGACY_PBKDF2_ITERATIONS:"identity.LegacyPasswordIterations",
  honoIdentityRoutes:"identity.NewHandler", HonoIdentityOptions:"identity.HandlerOptions",
  runAuthorizationCodeServiceContractTests:"contracttest.AuthorizationCodes and issuer code generation tests",
  RateLimiter:"identity.RateLimiter",RateLimiterOptions:"identity.RateLimiter",RateLimitResult:"identity.RateLimitResult",
  RateLimitStore:"identity.RateLimitStore",MemoryRateLimitStore:"identity.MemoryRateLimitStore",
  IdentityError: "identity.AccountError", IdentityErrorCode: "identity.AccountError.Code", IdentityErrorOptions: "identity.AccountError fields and Unwrap",
  IdentityErrorStatus: "HTTP status returned by identity.AccountError.HTTPStatus", identityErrorStatus: "identity.AccountError.HTTPStatus",
  isIdentityError: "errors.As with *identity.AccountError", generateSalt: "identity.NewPasswordSalt",
  RequestOtpOptions: "arguments to identity.EmailOTP.Request", VerifyOtpOptions: "arguments to identity.EmailOTP.Verify",
  AccountLockout:"identity.AccountLockout", AccountLockoutOptions:"identity.AccountLockout",
  LockoutStore:"identity.LockoutStore",LockoutRecord:"identity.LockoutRecord",LockoutStatus:"identity.LockoutStatus",
  LockoutFailureResult:"identity.LockoutStatus",MemoryLockoutStore:"identity.MemoryLockoutStore",MemoryLockoutStoreOptions:"identity.MemoryLockoutOptions",
  runRateLimitStoreContractTests:"contracttest.RateLimits",runLockoutStoreContractTests:"contracttest.Lockouts",
  TokenFlowRecord:"identity.TokenFlowRecord",TokenFlowStore:"identity.TokenFlowStore",TokenFlowService:"identity.TokenFlow",
  TokenFlowServiceOptions:"identity.TokenFlow",MemoryTokenFlowStore:"identity.MemoryTokenFlowStore",CreateTokenOptions:"identity.TokenOptions",CreatedToken:"identity.CreatedToken",TokenStatus:"identity.TokenStatus",
  OtpRecord:"identity.OTPRecord",OtpStore:"identity.OTPStore",MemoryOtpStore:"identity.MemoryOTPStore",EmailOtpService:"identity.EmailOTP",EmailOtpServiceOptions:"identity.EmailOTPOptions",RequestedOtp:"identity.IssuedOTP",VerifyOtpResult:"identity.OTPStatus",
  runTokenFlowStoreContractTests:"contracttest.TokenFlows",runOtpStoreContractTests:"contracttest.EmailCodes (multiple active records per pair)",
  runClientServiceContractTests: "contracttest.ClientAuthentication and contracttest.ClientOwners",
  runUserServiceContractTests: "contracttest.Users",
  UserService: "UserService", ClientService: "ServerClients and RegisteredClient.Owner",
  MemoryClientService: "oauthtest.Directory", MemoryUserService: "oauthtest.Directory",
  MemoryClientServiceOptions: "oauthtest.ClientFixture and NewDirectory parameters",
  MemoryUserServiceOptions: "oauthtest.UserFixture and NewDirectory parameters",
  Scope: "Scope", parseScope: "ParseScope",
  AuthenticatedEvent: "ClientAuthenticated and ClientEvent.Tokens",
  TokenRefreshedEvent: "ClientTokenRefreshed and ClientEvent.Tokens",
  LoggedOutEvent: "ClientLoggedOut and ClientEvent.Reason", ErrorEvent: "ClientFailed and ClientEvent.Err",
  OAuth2ClientEvent: "ClientEvent", OAuth2ClientEventListener: "ClientSession.Subscribe callback",
  TokenBundle: "ClientToken and ClientEvent.Tokens",
  Client: "Client", User: "User", Token: "Token",
  TokenReader: "TokenReader", TokenTypeHint: "TokenHint",
  TokenConfirmation: "Confirmation", ActorClaim: "Actor", ScopeDecision: "ScopeDecision",
  AuthenticationRequest: "AuthorizationPrompt", AuthorizeAuthenticationRequest: "AuthorizationPrompt",
  AuthenticationOutcome: "AuthorizationApproval", satisfiesAuthenticationRequest: "SatisfiesAuthenticationRequest",
  AccessTokenRequest: "AccessTokenRequest", AuthenticationContext: "AuthenticationContext",
  OAuth2Error: "Error, NewError", OAuth2ErrorOptions: "ErrorOptions",
  toOAuth2Error: "ProtocolError", isOAuth2Error: "errors.As with *Error",
  isGrantType: "ParseGrantType", isUpstreamOAuth2Error: "Error.IsUpstream", isLocalOAuth2Error: "!Error.IsUpstream",
  Clock: "Clock", systemClock: "time.Now supplied by the application", epochSeconds: "time.Time.Unix",
  encodeBasicAuth: "BasicAuth", parseBasicAuth: "ParseBasicAuth", tryParseBasicAuth: "ParseBasicAuth",
  generateCodeVerifier: "NewVerifier", validateCodeVerifier: "ValidVerifier",
  generateCodeChallenge: "S256Challenge (S256)", generateState: "NewVerifier",
  ClientAuthenticationMethod: "ClientAuthMethod", AuthenticatedClient: "AuthenticatedClient",
  authenticateRequestClient: "AuthenticateClient", AuthorizationCode: "AuthorizationCode",
  AuthorizationCodeTokenStore: "AuthorizationCodeTokenStore", DeviceCodeTokenStore: "DeviceCodeTokenStore",
  DeviceAuthorizationKey: "DeviceKey", deviceAuthorizationKey: "ByDeviceCode, ByUserCode",
  DeviceAuthorization: "DeviceAuthorization", RefreshTokenStore: "RefreshTokenStore", CodeExchange: "CodeExchange, SettleCodeExchange",
  ResourcePolicy:"ResourcePolicy", ResourcePolicyContext:"grant type argument of ResourcePolicy",
  TokenStore: "TokenStore", TokenGenerator: "TokenGenerator", TokenPolicy: "TokenPolicy",
  opaqueTokenGenerator: "OpaqueTokenGenerator", defaultTokenPolicy: "NewDefaultTokenPolicy",
  DefaultTokenPolicyOptions: "TokenPolicyOptions", DiscoveryCache: "DiscoveryCache",
  DiscoveryCacheEntry: "DiscoveryEntry", MemoryDiscoveryCache: "MemoryDiscoveryCache",
  CombinedTokenReader: "CombinedTokenReader", CombinedTokenReaderOptions: "CombinedTokenReaderOptions",
  IntrospectionTokenReader: "IntrospectionTokenReader", JwksTokenReader: "JWKSTokenReader",
  JwksTokenReaderOptions: "JWKSOptions", MemoryDpopReplayStore: "MemoryDPoPReplayStore",
  DpopReplayStore: "DPoPReplayStore", DpopNonceOptions: "DPoPNoncePolicy",
  verifyDpopProof: "DPoPVerifier.Verify", generateDpopKey: "NewDPoPKey", DpopKey: "DPoPKey",
  createDpopProof: "DPoPKey.Proof", deriveSealKey: "oauthcrypto.DeriveSealKey",
  seal: "oauthcrypto.SealKey.Seal", unseal: "oauthcrypto.SealKey.Open",
  ClientCredentialsGrant: "ClientCredentialsGrant",
  IdentityUser: "User", IdentityUserStore: "identity.UserStore and identity.ImportedCredentials",
  ReplaceCredentialBinding: "imported argument of identity.UserStore.ReplaceCredential",
  IdentityUserContractProfile: "contracttest.IdentityProfile", IdentityUserStoreContractFixture: "contracttest.IdentityUserFixture",
  IdentityUserStoreContractOptions: "contracttest.IdentityUsers parameters", runIdentityUserStoreContractTests: "contracttest.IdentityUsers",
  SessionData:"bff.Session",SessionSummary:"identity.SessionSummary",RevocableSessionService:"identity.RevocableSessions",ListableSessionService:"identity.ListableSessions",
  EncryptedCookieSessionStore: "bff.EncryptedCookieOptions and bff.CookieKeys",
  EncryptedCookieAuthRequestStorage: "bff.EncryptedCookieOptions and bff.CookieKeys",
  BackchannelLogoutSubject: "LogoutSubject", HonoBffBackchannelOptions: "bff.BackchannelLogoutOptions",
  BackchannelLogoutStore: "bff.BackchannelLogoutStore", supportsBackchannelLogout: "bff.BackchannelLogoutOptions.Store (required interface)",
  runSessionStoreContractTests:"contracttest.BFFSessions",
  runRevocableSessionServiceContractTests:"contracttest.BFFSessions",runListableSessionServiceContractTests:"contracttest.BFFSessions",
  DEFAULT_PASSKEY_ALGORITHMS: "passkey.DefaultAlgorithms", PASSKEY_AMR: "passkey.AMR", PasskeyAlgorithm: "passkey.Algorithm",
  PasskeyRegistrationOptions: "passkey.Ceremony.Options", PasskeyAuthenticationOptions: "passkey.Ceremony.Options",
  PasskeyRegistrationResponse: "passkey.RegistrationResponse", PasskeyAuthenticationResponse: "raw JSON passed to passkey.Service.FinishAuthentication",
  PasskeyService:"passkey.Service", PasskeyServiceOptions:"passkey.Options", FinishPasskeyAuthenticationOptions:"passkey.Service.FinishAuthenticationWithKey arguments",
  PasskeyCeremony: "passkey.Ceremony", PasskeyRelyingParty: "passkey.Options RPID, Name and Origins", PasskeyUser: "passkey.User",
  PasskeyVerification: "passkey.Verification and error", PasskeyVerifyFailureReason: "passkey.ErrExpired, ErrUnknown, ErrInvalid, ErrSignCount and ErrReplay",
  PasskeyRegistration: "passkey.Verification and error", PasskeyRegistrationFailureReason: "passkey.ErrExpired, ErrInvalid, ErrDuplicate and ErrLimit",
  StartPasskeyAuthenticationOptions: "passkey.Service.BeginAuthentication arguments", StartPasskeyRegistrationOptions: "passkey.Service.BeginRegistration arguments",
  FinishPasskeyRegistrationOptions: "passkey.Service.FinishRegistration arguments",
  Passkey:"identity/passkey.Credential",PasskeyAddResult:"identity/passkey.AddResult",PasskeyUse:"identity/passkey.Use",
  PasskeyStore:"identity/passkey.Store",PasskeyChallenge:"identity/passkey.Challenge",PasskeyChallengeStore:"identity/passkey.ChallengeStore",
  MemoryPasskeyStore:"identity/passkey.MemoryStore",MemoryPasskeyChallengeStore:"identity/passkey.MemoryStore",
  runPasskeyStoreContractTests:"contracttest.Passkeys",runPasskeyChallengeStoreContractTests:"contracttest.Passkeys",
  MfaService:"identity.MFAService", MfaServiceOptions:"identity.MFAOptions", MfaTotpOptions:"identity.TOTP and MFAOptions.Window",
  MfaEnrollmentStart:"identity.MFAEnrollment", MfaEnrollmentConfirmation:"identity.MFAConfirmation", MfaEnrollmentStatus:"identity.MFAStatus",
  MfaVerification:"identity.MFAVerification", MfaVerifyFailureReason:"identity.MFAVerification.Reason", MfaVerifyOptions:"identity.MFAMethod",
  StartEnrollmentOptions:"issuer and account arguments to MFAService.StartEnrollment", RateLimiterLike:"identity.AttemptLimiter",
  MfaStore:"identity.MFAStore", MfaTotpRecord:"identity.TOTPRecord", MemoryMfaStore:"identity.MemoryMFAStore",
  buildOtpauthUri:"identity.TOTP.ProvisioningURI", OtpauthUriOptions:"arguments to identity.TOTP.ProvisioningURI",
  GeneratedTotpSecret:"identity.NewTOTPSecret and identity.DecodeTOTPSecret",
  TotpAlgorithm:"identity.TOTP.Algorithm", TotpVerification:"step and match results from identity.TOTP.Match",
  GenerateTotpCodeOptions:"identity.TOTP and arguments to Code", VerifyTotpCodeOptions:"identity.TOTP and arguments to Match",
  GeneratedRecoveryCodes:"[]identity.RecoveryCode", GenerateRecoveryCodesOptions:"count argument to identity.NewRecoveryCodes",
  RECOVERY_CODE_LENGTH:"identity.RecoveryCodeLength", verifyRecoveryCode:"identity.MatchRecoveryCode",
  RecoveryCodeVerification:"index and match results from identity.MatchRecoveryCode", VerifyRecoveryCodeOptions:"arguments to identity.MatchRecoveryCode",
  generateTotpSecret:"identity.NewTOTPSecret", decodeTotpSecret:"identity.DecodeTOTPSecret",
  generateTotpCode:"identity.TOTP.Code", verifyTotpCode:"identity.TOTP.Match",
  normalizeRecoveryCode:"identity.NormalizeRecoveryCode",hashRecoveryCode:"identity.RecoveryHash",
  generateRecoveryCodes:"identity.NewRecoveryCodes",parsePhc:"identity.ParsePHC",PhcHash:"identity.PHCHash",
  PasswordCredential:"identity.PasswordCredential", PasswordHashParams:"identity.PasswordParams",
  runMfaStoreContractTests:"contracttest.MFA",
  runTokenExchangeContractTests:"contracttest.Delegation",
  runDeviceAuthorizationServiceContractTests: "contracttest.DeviceAuthorizations and issuer code generation test",
  runDiscoveryCacheContractTests: "contracttest.DiscoveryCache",
  runDpopTokenStorageContractTests: "contracttest.DPoPTokenStorage",
  runDpopReplayStoreContractTests: "contracttest.DPoPReplayStore",
  runTokenReaderContractTests: "contracttest.TokenReader",
};
const partial: Record<string, [string, number]> = {
  IdentityService: ["identity.Service",430], IdentityServiceOptions: ["identity.ServiceOptions",430],
  HonoBff:["bff.Handler",432],HonoBffOptions:["bff.Options",432],SessionStore:["bff.SessionStore",432],
  MemorySessionStore:["bff.MemorySessionStore",432],
  PasswordIdentityService:["identity.PasswordHasher",430],
  PasswordGrant: ["PasswordGrant",428], PasswordGrantOptions:["PasswordGrant.Authenticate",428], PasswordGrantServices:["ServerServices and PasswordGrant.Authenticate",428],
  TokenExchangeGrant:["TokenExchangeGrant",428],TokenExchangeGrantOptions:["TokenExchangeGrant.MayAct and ServerServices.ResourcePolicy",428],
  TokenExchangeContext:["TokenExchangeContext",428],TokenExchangeGrantServices:["ServerServices",428],
  DeviceAuthorizationGrant: ["DeviceCodeGrant", 428], DeviceAuthorizationGrantOptions: ["DeviceCodeGrant fields", 428],
  DeviceAuthorizationGrantServices: ["ServerServices and DeviceAuthorizationStore", 428],
  AuthorizationCodeGrant: ["AuthorizationCodeGrant", 428],
  AuthorizationCodeGrantOptions: ["AuthorizationCodeGrant.Approve and AuthorizationServerOptions", 428],
  AuthorizationCodeGrantServices: ["ServerServices and AuthorizationCodeStore", 428],
  RefreshTokenGrant: ["RefreshTokenGrant", 428], RefreshTokenGrantServices: ["ServerServices and RefreshTokenStore", 428],

  IntrospectionTokenReaderOptions: ["IntrospectionTokenReader fields and DirectClientOptions", 425],
  MemoryDiscoveryCacheOptions: ["NewMemoryDiscoveryCache parameters", 423],
  DpopProof: ["DPoPVerifier.Verify returns the verified thumbprint", 425],
  AuthorizationServer: ["AuthorizationServer", 427], AuthorizationServerOptions: ["AuthorizationServerOptions", 427],
  DirectClient: ["DirectClient", 424], DirectClientOptions: ["DirectClientOptions", 424],
  TokenResponse: ["ClientToken", 424], AuthorizationRedirect: ["AuthorizationRequest", 424],
  ResourceServer: ["BearerHandler, DPoPHandler and RequestToken", 425],
  ResourceServerOptions: ["ResourceServerOptions", 425], AuthenticatedContext: ["RequestToken", 425], DpopOptions: ["DPoPVerifier", 425],
  HonoResourceServer: ["net/http resource handlers", 425], ExpressResourceServer: ["net/http resource handlers", 425],
  HonoAuthorizationServer: ["AuthorizationServer.ServeHTTP", 427], ExpressAuthorizationServer: ["AuthorizationServer.ServeHTTP", 427],
  runCodeExchangeContractTests: ["contracttest.CodeExchange and CodeClaims", 423],
  runDeviceCodeExchangeContractTests: ["contracttest.CodeExchange and CodeClaims", 423],
  runTokenGeneratorContractTests: ["contracttest.TokenGenerator", 423],
  runTokenPolicyContractTests: ["contracttest.TokenPolicy", 423],
};

function issue(n: number): string {
  return `[#${n}](https://github.com/udibo/oauth2/issues/${n})`;
}

function disposition({ name, file, specifier }: PublicSymbol): [string, string] {
  if (specifier.includes("/react")) return ["Browser UI", "TypeScript"];
  if (Object.hasOwn(implemented, name)) return [implemented[name], "Available"];
  if (file === "errors.ts" && name.endsWith("Error") && name !== "OAuth2Error") {
    return ["Error, constructed with the corresponding OAuth error code", "Available"];
  }
  if (/^(IndexedDB|SessionStorage|LocalStorage|Browser)/.test(name) && file.startsWith("client/")) {
    return ["Browser API", "TypeScript"];
  }
  if (Object.hasOwn(partial, name)) return [partial[name][0], `Partial · ${issue(partial[name][1])}`];
  if (specifier.includes("/hono/bff")) return ["Pending", issue(432)];
  if (specifier.includes("/express/") || specifier.includes("/hono/")) return ["Framework-specific adapter", issue(434)];
  if (specifier.includes("/testing/contract")) return ["Pending", issue(423)];
  if (specifier.includes("/identity/passkeys")) return ["Pending", issue(431)];
  if (specifier.includes("/identity")) return ["Pending", issue(430)];
  if (specifier.includes("/client")) return ["Pending", issue(424)];
  if (specifier.includes("/server/resource") || /jwks-token-reader|introspection-token-reader|resource-server/.test(file)) return ["Pending", issue(425)];
  if (file.includes("/grants/")) return ["Pending", issue(428)];
  if (file.startsWith("server/services/")) return ["Pending", issue(422)];
  if (file.startsWith("server/")) return ["Pending", issue(427)];
  if (specifier.includes("/testing")) return ["Pending", issue(434)];
  return ["Pending", issue(421)];
}

const root = fileURLToPath(new URL("../../typescript/", import.meta.url));
const symbols = publicSymbols(root);
const names = new Set(symbols.map((s) => s.name));
for (const name of [...Object.keys(implemented), ...Object.keys(partial)]) {
  if (!names.has(name)) throw new Error(`Go mapping refers to an unknown TypeScript export: ${name}`);
}
const lines = [
  "# TypeScript to Go export map", "",
  `This inventory covers ${symbols.length} public TypeScript exports, grouped by import path. Go names refer to ` +
    "the root oauth2 package unless a different package is named. Partial entries link to the remaining work. " +
    "Browser components use the TypeScript implementation.", "",
  "Regenerate from the repository with `node go/scripts/export-map.ts`. CI checks this file against the published TypeScript entrypoints.", "",
];
lines.push("## Client and handler methods", "",
  "| TypeScript operation | Go operation |", "| --- | --- |",
  "| DirectClient.login and handleAuthorizationCallback | DirectClient.Authorize and AuthorizationRequest.Callback, or AuthorizeStored and CallbackStored |",
  "| Verify the ID token from a code exchange | DirectClient.VerifyIDToken |",
  "| DirectClient.logout (RP-initiated redirect) | DirectClient.EndSessionURL |",
  "| DirectClient.refresh and revoke | DirectClient.Refresh and DirectClient.Revoke |",
  "| DirectClient.request | DirectClient.DoResource or DoResourceWithRefresh |",
  "| ResourceServer bearer and DPoP authentication | BearerHandler or DPoPHandler, followed by RequestToken |",
  "| Serialize an OAuth error or Problem Details response | Error.Write with OAuthFormat or ProblemDetailsFormat |", "");
for (const entry of new Set(symbols.map((s) => s.specifier))) {
  lines.push(`## \`${entry}\``, "", "| TypeScript export | Go API | Status |", "| --- | --- | --- |");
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
    process.stderr.write("Go export inventory is stale. Run node go/scripts/export-map.ts.\n");
    process.exitCode = 1;
  }
} else {
  writeFileSync(target, output);
}
