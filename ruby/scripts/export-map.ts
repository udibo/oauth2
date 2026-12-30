import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols } from "../../typescript/scripts/_exports.ts";

const api = new Map([
  ["checkPermissions", "Udibo::OAuth2.check_permissions"],
  ["runRevocableSessionServiceContractTests", "Udibo::OAuth2::Testing::Contracts.revocable_session_service"],
  ["runListableSessionServiceContractTests", "Udibo::OAuth2::Testing::Contracts.listable_session_service"],
  ["MemorySessionStore", "Udibo::OAuth2::MemorySessionStore"],
  ["RefreshLease", "Udibo::OAuth2::MemorySessionStore::Lease"],
  ["runSessionStoreContractTests", "Udibo::OAuth2::Testing::Contracts.session_store"],
  ["MemoryAuthRequestStorage", "Udibo::OAuth2::MemoryAuthRequestStorage"],
  ["runAuthRequestStorageContractTests", "Udibo::OAuth2::Testing::Contracts.auth_request_storage"],
  ["ExternalAuthError", "Udibo::OAuth2::Identity::ExternalError"],
  ["ExternalAuthFlow", "Udibo::OAuth2::Identity::ExternalAuthFlow"],
  ["oidcProvider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["githubProvider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["googleProvider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["microsoftProvider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["appleProvider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["discordProvider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["oauth2Provider", "Udibo::OAuth2::Identity::ExternalAuthFlow.new"],
  ["PasskeyService", "Udibo::OAuth2::Identity::PasskeyService"],
  ["MemoryPasskeyStore", "Udibo::OAuth2::Identity::MemoryPasskeyStore"],
  ["MemoryPasskeyChallengeStore", "Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore"],
  ["runPasskeyStoreContractTests", "Udibo::OAuth2::Testing::Contracts.passkey_store"],
  ["runPasskeyChallengeStoreContractTests", "Udibo::OAuth2::Testing::Contracts.passkey_challenge_store"],
  ["runLockoutStoreContractTests", "Udibo::OAuth2::Testing::Contracts.lockout_store"],
  ["runMfaStoreContractTests", "Udibo::OAuth2::Testing::Contracts.mfa_store"],
  ["runRateLimitStoreContractTests", "Udibo::OAuth2::Testing::Contracts.rate_limit_store"],
  ["runIdentityUserStoreContractTests", "Udibo::OAuth2::Testing::Contracts.identity_user_store"],
  ["runOtpStoreContractTests", "Udibo::OAuth2::Testing::Contracts.otp_store"],
  ["runTokenFlowStoreContractTests", "Udibo::OAuth2::Testing::Contracts.token_flow_store"],
  ["IdentityService", "Udibo::OAuth2::Identity::MailService"],
  ["IdentityError", "Udibo::OAuth2::Identity::Error"],
  ["MemoryRateLimitStore", "Udibo::OAuth2::Identity::MemoryRateLimitStore"],
  ["DefaultRateLimiter", "Udibo::OAuth2::Identity::RateLimiter"],
  ["DefaultAccountLockout", "Udibo::OAuth2::Identity::Lockout"],
  ["MemoryLockoutStore", "Udibo::OAuth2::Identity::MemoryLockoutStore"],
  ["MemoryOtpStore", "Udibo::OAuth2::Identity::MemoryOtpStore"],
  ["MemoryTokenFlowStore", "Udibo::OAuth2::Identity::MemoryTokenFlowStore"],
  ["MfaService", "Udibo::OAuth2::Identity::MfaService"],
  ["MemoryMfaStore", "Udibo::OAuth2::Identity::MemoryMfaStore"],
  ["hashPassword", "Udibo::OAuth2::Identity::PasswordHasher#create"],
  ["verifyPassword", "Udibo::OAuth2::Identity::PasswordHasher#verify?"],
  ["PasswordCredential", "Udibo::OAuth2::Identity::PasswordCredential"],
  ["PasswordHasher", "Udibo::OAuth2::Identity::PasswordHasher"],
  ["LegacyPasswordVerifier", "Udibo::OAuth2::Identity::LegacyVerifier"],
  ["PasswordNotCheckedError", "Udibo::OAuth2::Identity::PasswordNotChecked"],
  ["parsePhc", "Udibo::OAuth2::Identity::LegacyVerifier.parse_phc"],
  ["pbkdf2Verifier", "Udibo::OAuth2::Identity::LegacyVerifier.new"],
  ["generateTotpSecret", "Udibo::OAuth2::Identity::Totp.generate"],
  ["decodeTotpSecret", "Udibo::OAuth2::Identity::Totp.decode"],
  ["generateTotpCode", "Udibo::OAuth2::Identity::Totp#code"],
  ["verifyTotpCode", "Udibo::OAuth2::Identity::Totp#verify"],
  ["generateRecoveryCodes", "Udibo::OAuth2::Identity::RecoveryCodes.generate"],
  ["hashRecoveryCode", "Udibo::OAuth2::Identity::RecoveryCodes.digest"],
  ["normalizeRecoveryCode", "Udibo::OAuth2::Identity::RecoveryCodes.normalize"],
  ["verifyRecoveryCode", "Udibo::OAuth2::Identity::RecoveryCodes.verify"],
  ["HonoBff", "Udibo::OAuth2::Bff"],
  ["AuthorizationServer", "Udibo::OAuth2::AuthorizationServer"],
  ["ResourceServer", "Udibo::OAuth2::ResourceServer"],
  ["verifyDpopProof", "Udibo::OAuth2::DpopVerifier"],
  ["ClientService", "Udibo::OAuth2::ClientService"],
  ["MemoryClientService", "Udibo::OAuth2::Testing::MemoryClientService"],
  ["runClientServiceContractTests", "Udibo::OAuth2::Testing::Contracts.client_service"],
  ["UserService", "Udibo::OAuth2::UserService"],
  ["MemoryUserService", "Udibo::OAuth2::Testing::MemoryUserService"],
  ["runUserServiceContractTests", "Udibo::OAuth2::Testing::Contracts.user_service"],
  ["AuthorizationCode", "Udibo::OAuth2::AuthorizationCode"],
  ["AuthorizationCodeService", "Udibo::OAuth2::AuthorizationCodeService"],
  ["AuthorizationCodeServiceDefaults", "Udibo::OAuth2::AuthorizationCodeService"],
  ["MemoryAuthorizationCodeService", "Udibo::OAuth2::Testing::MemoryAuthorizationCodeService"],
  ["runAuthorizationCodeServiceContractTests", "Udibo::OAuth2::Testing::Contracts.authorization_code_service"],
  ["TokenPolicy", "Udibo::OAuth2::TokenPolicy"],
  ["defaultTokenPolicy", "Udibo::OAuth2::TokenPolicy.new"],
  ["TokenGenerator", "Udibo::OAuth2::TokenGenerator"],
  ["opaqueTokenGenerator", "Udibo::OAuth2::TokenGenerator.new"],
  ["runTokenPolicyContractTests", "Udibo::OAuth2::Testing::Contracts.token_policy"],
  ["runTokenGeneratorContractTests", "Udibo::OAuth2::Testing::Contracts.token_generator"],
  ["DpopReplayStore", "Udibo::OAuth2::DpopReplayStore"],
  ["MemoryDpopReplayStore", "Udibo::OAuth2::MemoryDpopReplayStore"],
  ["runDpopReplayStoreContractTests", "Udibo::OAuth2::Testing::Contracts.dpop_replay_store"],
  ["DeviceAuthorization", "Udibo::OAuth2::DeviceAuthorization"],
  ["DeviceAuthorizationService", "Udibo::OAuth2::DeviceAuthorizationService"],
  ["MemoryDeviceAuthorizationService", "Udibo::OAuth2::Testing::MemoryDeviceAuthorizationService"],
  ["runDeviceAuthorizationServiceContractTests", "Udibo::OAuth2::Testing::Contracts.device_authorization_service"],
  ["Token", "Udibo::OAuth2::Token"],
  ["JwksTokenReader", "Udibo::OAuth2::JwksTokenReader"],
  ["IntrospectionTokenReader", "Udibo::OAuth2::IntrospectionTokenReader"],
  ["CombinedTokenReader", "Udibo::OAuth2::CombinedTokenReader"],
  ["TokenReader", "Udibo::OAuth2::TokenReader"],
  ["TokenStore", "Udibo::OAuth2::TokenStore"],
  ["RefreshToken", "Udibo::OAuth2::RefreshToken"],
  ["RefreshTokenStore", "Udibo::OAuth2::RefreshTokenStore"],
  ["AuthorizationCodeTokenStore", "Udibo::OAuth2::AuthorizationCodeTokenStore"],
  ["DeviceCodeTokenStore", "Udibo::OAuth2::DeviceCodeTokenStore"],
  ["CodeExchange", "Udibo::OAuth2::CodeExchange"],
  ["MemoryTokenStore", "Udibo::OAuth2::Testing::MemoryTokenStore"],
  ["runTokenStoreContractTests", "Udibo::OAuth2::Testing::Contracts.token_store"],
  ["runTokenReaderContractTests", "Udibo::OAuth2::Testing::Contracts.token_reader"],
  ["runTokenExchangeContractTests", "Udibo::OAuth2::Testing::Contracts.token_exchange"],
  ["runDpopTokenStorageContractTests", "Udibo::OAuth2::Testing::Contracts.dpop_token_storage"],
  ["runCodeExchangeContractTests", "Udibo::OAuth2::Testing::Contracts.code_exchange"],
  ["runDeviceCodeExchangeContractTests", "Udibo::OAuth2::Testing::Contracts.device_code_exchange"],
  ["runTokenRotationContractTests", "Udibo::OAuth2::Testing::Contracts.token_rotation"],
  ["isPublicSuffix", "Udibo::OAuth2::PublicSuffix.public_suffix?"],
  ["publicSuffixListInfo", "Udibo::OAuth2::PublicSuffix.info"],
  ["matchRedirectUri", "Udibo::OAuth2::RedirectUri.match"],
  ["isRedirectUriPattern", "Udibo::OAuth2::RedirectUri.pattern?"],
  ["checkRedirectUriPattern", "Udibo::OAuth2::RedirectUri.check_pattern"],
  ["DirectClient", "Udibo::OAuth2::DirectClient"],
  ["Scope", "Udibo::OAuth2::Scope"],
  ["PrivateNetworkRefusedError", "Udibo::OAuth2::PrivateNetworkRefusedError"],
  ["DEFAULT_DISCOVERY_TTL_MS", "Udibo::OAuth2::DEFAULT_DISCOVERY_TTL_MS"],
  ["DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES", "Udibo::OAuth2::DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES"],
  ["DiscoveryCache", "Udibo::OAuth2::DiscoveryCache"],
  ["DiscoveryCacheEntry", "Udibo::OAuth2::DiscoveryCacheEntry"],
  ["MemoryDiscoveryCache", "Udibo::OAuth2::MemoryDiscoveryCache"],
  ["runDiscoveryCacheContractTests", "Udibo::OAuth2::Testing::Contracts.discovery_cache"],
  ["generateSigningKey", "Udibo::OAuth2::SigningKey.generate"],
  ["SigningKey", "Udibo::OAuth2::SigningKey"],
  ["importSigningKeyJwk", "Udibo::OAuth2::SigningKey.new"],
  ["signJwt", "Udibo::OAuth2::Jwt.sign"],
  ["verifyJwt", "Udibo::OAuth2::Jwt.verify"],
  ["Clock", "Udibo::OAuth2::Clock"],
  ["FakeTenant", "Udibo::OAuth2::Testing::FakeTenant"],
  ["createFakeTenant", "Udibo::OAuth2::Testing::FakeTenant.new"],
  ["TestPasskeyAuthenticator", "Udibo::OAuth2::Testing::TestPasskeyAuthenticator"],
  ["createMemoryAuthorizationServer", "Udibo::OAuth2::Testing::MemoryAuthorizationServer.new"],
  ["MemoryAuthorizationServerHarness", "Udibo::OAuth2::Testing::MemoryAuthorizationServer"],
  ["ManualClock", "Udibo::OAuth2::Testing::ManualClock"],
  ["validateCodeVerifier", "Udibo::OAuth2::Crypto.valid_verifier?"],
  ["toOAuth2Error", "Udibo::OAuth2::Error.at_boundary"],
  ["OAuth2Error", "Udibo::OAuth2::Error"],
  ["parseScope", "Udibo::OAuth2::Scope.parse"],
  ["encodeBasicAuth", "Udibo::OAuth2::Basic.encode"],
  ["parseBasicAuth", "Udibo::OAuth2::Basic.parse"],
  ["Secret", "Udibo::OAuth2::Secret"],
]);
// Type-only exports often belong to a keyword list, a record or a block in Ruby.
// Keep the destination executable so docs.rb can resolve the exact public member.
const notes = new Map<string, string>();
function describe(names: string, target: string, note: string) {
  for (const name of names.split(/\s+/)) {
    if (api.has(name)) throw Error("Duplicate export " + name);
    api.set(name, "Udibo::OAuth2" + (target.startsWith(".") ? "" : "::") + target);
    notes.set(name, note);
  }
}
const catalog = JSON.parse(readFileSync(new URL("../udibo-oauth2/lib/udibo/oauth2/errors.json", import.meta.url), "utf8"));
for (const code of Object.keys(catalog)) {
  if (code === "not_found") continue;
  const name = code === "server_error" ? "ServerError" : code.replace(/(^|_)([a-z])/g, (_, _sep, c) => c.toUpperCase()) + "Error";
  describe(name, "Error.new", "code: " + JSON.stringify(code));
}
describe("OAuth2ErrorCode OAuth2ProblemDetailsExtensions", "Error#code", "OAuth code on the exception");
describe("OAuth2ErrorOptions", "Error.new", "Keywords");
describe("OAuth2ErrorClass isOAuth2Error", "Error", "Ruby exception class and is_a?");
describe("isLocalOAuth2Error isUpstreamOAuth2Error", "Error#upstream?", "False for local errors");
describe("ScopeSyntaxError", "Scope.parse", "Raises ArgumentError on invalid syntax");
describe("SecretInput", "Secret.new", "Explicit string wrapping");
describe("SECRET_PLACEHOLDER", "Secret::REDACTED", "Reserved redaction string");
describe("isSecretPlaceholder", "Secret.placeholder?", "Reserved value predicate");
describe("BasicAuth tryParseBasicAuth", "Basic.parse", "Pair or nil");
describe("base64urlEncode", "Crypto.base64url", "Binary string input");
describe("base64urlDecode", "Crypto.decode", "Binary string output");
describe("timingSafeEqualString", "Crypto.secure_equal?", "Digest comparison");
describe("randomToken", "Crypto.random_token", "Wrapped credential");
describe("sha256Hash", "Crypto.sha256", "Hex digest");
describe("deriveSealKey", "Sealer.new", "Purpose-specific key");
describe("seal", "Sealer#seal", "Authenticated bytes");
describe("unseal", "Sealer#open", "Authenticated bytes");
describe("sealJson", "Sealer#seal_json", "Authenticated JSON");
describe("unsealJson", "Sealer#open_json", "Authenticated JSON");
for (const constant of ["CODE_VERIFIER_PATTERN", "CODE_VERIFIER_MIN_LENGTH", "CODE_VERIFIER_MAX_LENGTH"]) {
  describe(constant, "Crypto::" + constant, "PKCE syntax");
}
describe("generateState", "Crypto.generate_state", "Random UUID");
describe("generateCodeVerifier", "Crypto.generate_code_verifier", "Wrapped verifier");
describe("validateCodeChallenge", "Crypto.valid_challenge?", "Syntax check");
describe("verifyCodeChallenge", "Crypto.verify_challenge?", "S256");
describe("getChallengeMethod challengeMethods ChallengeMethod ChallengeMethods", "Crypto.challenge_method", "String-keyed callable lookup");
describe("generateCodeChallenge", "Crypto.challenge", "S256");
describe("systemClock", "Clock.new", "Default clock");
describe("epochSeconds", "Clock#now", "Use Time#to_i");
describe("jwtTokenGenerator JwtTokenGeneratorOptions", "JwtTokenGenerator.new", "Signing provider, clock and claim keywords");
describe("JwtAccessTokenClient AccessTokenFormat AccessTokenExtensions AccessTokenRequest", "JwtTokenGenerator#generate_access_token", "Registered client and token request keywords");
describe("RefreshTokenRequest", "TokenGenerator#generate_refresh_token", "Request keywords");
describe("checkClientTokenSizes CheckClientTokenSizesOptions ClientTokenSizes TokenSize", ".check_client_token_sizes", "Signed sample sizes by token kind");
describe("DEFAULT_MAX_ACCESS_TOKEN_BYTES", "DEFAULTS", "max_access_token_bytes");
describe("DEFAULT_MAX_ID_TOKEN_BYTES", "DEFAULTS", "max_id_token_bytes");
describe("SIGNING_ALGORITHMS", "SigningKey::ALGORITHMS", "Issuer algorithms");
describe("SigningKeyProvider StaticSigningKeyProvider", "StaticSigningKeyProvider", "Signing key provider protocol");
describe("RotatingSigningKeyProvider", "RotatingSigningKeyProvider", "Current and previous keys");
describe("RotatingSigningKeyProviderOptions", "RotatingSigningKeyProvider.new", "Keywords");
describe("GenerateSigningKeyOptions SigningAlgorithm", "SigningKey.generate", "algorithm keyword");
describe("exportSigningKeyJwk", "SigningKey#private_jwk", "Use public_jwk for public export");
describe("VerifyJwtOptions", "Jwt.verify", "Keywords");
describe("IsPublicSuffix", "PublicSuffix.public_suffix?", "Predicate");
describe("RedirectUriPatternRule RedirectUriPatternViolation", "RedirectUri.check_pattern", "Validation result");
describe("AuthenticationRequest AuthorizeAuthenticationRequest", "AuthenticationRequest.new", "String-keyed authorization parameters");
describe("AuthenticationContext AuthenticationOutcome satisfiesAuthenticationRequest", "AuthenticationRequest#satisfied_by?", "Login record with recorded time and reauthentication flag");
describe("ClientCredentials", "AuthorizationServer::client_credentials", "Client ID, wrapped secret and method");
describe("AuthenticatedClient", "AuthorizationServer::authenticated_client", "Registered client and effective method");
describe("authenticateRequestClient", "AuthorizationServer#authenticate_client", "Read and authenticate an OAuth form request");
describe("ResolvedEndpoints", "AuthorizationServer#endpoints", "Frozen absolute URLs");
describe("EndpointKey ENDPOINT_PATHS ENDPOINT_METHODS", "ENDPOINTS", "Endpoint names, paths and HTTP methods");
describe("localAuthServerFetch", "AuthorizationServer#local_transport", "Issuer-restricted in-process transport");
describe("BUILT_IN_GRANT_TYPES", "AuthorizationServer::BUILT_IN_GRANT_TYPES", "Discovery order");
describe("isGrantType", "GrantType.valid?", "Visible ASCII");
describe("BEARER_TOKEN", "ResourceServer::BEARER_TOKEN", "Authorization field pattern");
describe("DPOP_TOKEN", "ResourceServer::DPOP_TOKEN", "Authorization field pattern");
describe("TokenReuseEvent RotatedOutRevocationEvent", "AuthorizationServer::family_event", "Frozen refresh family result");
describe("CodeReuseEvent", "AuthorizationServer::code_event", "Client and digest only");
describe("EndSessionContext", "AuthorizationServer::end_session_context", "Verified subject and untrusted hint");
describe("EndSessionResult", "AuthorizationServer::end_session_result", "Refusal, ordered headers and fallback");
describe("acceptScope", "AuthorizationServer#accept_scope", "Policy-filtered scope");
describe("ScopeDecision", "scope_decision", "RBS policy result");
describe("HandleConsentFn HonoHandleConsentFn ExpressHandleConsentFn", "AuthorizationServer::consent", "Keyword callable shared across adapters");
describe("AuthorizationServerOptions AuthorizationServerConstructor AuthorizationServerGrants AuthorizationServerServices AuthenticateUserFn EndSessionFn", "AuthorizationServer.new", "Keyword configuration and callable services");
for (const grant of ["ClientCredentials", "AuthorizationCode", "Password", "RefreshToken", "DeviceAuthorization", "TokenExchange"]) {
  const slot = grant === "DeviceAuthorization" ? "device_code" : grant.replace(/[A-Z]/g, c => "_" + c.toLowerCase()).slice(1);
  describe(grant + "Grant " + grant + "GrantServices", "AuthorizationServer.new", slot + " slot and server-level services");
}
describe("AuthorizationServerContext", "AuthorizationServer.resolve", "Select a prevalidated server once per request");
describe("TokenRequest AuthorizeParameters", "AuthorizationServer#call", "Request value");
describe("AuthorizationServerMetadata TokenResponse IntrospectionResponse ErrorResponse DeviceAuthorizationResponse", "AuthorizationServer#call", "JSON response body");
describe("Authorization", "Authorization", "Immutable authorization snapshot");
describe("AuthorizationInit OrganizationContext", "Authorization.new", "Grant keywords and active organization");
describe("authorizationFromClaims", "Authorization.from_claims", "String-keyed verified claims");
describe("AuthorizationFailure", "Authorization#unmet", "First missing grant");
describe("OrganizationMatch", "Authorization#in_organization?", "Select by ID or slug");
describe("OrganizationRequirement RequireConditions", "Authorization#require!", "Non-scope conditions after scope checks");
describe("ResourceServerConstructor ResourceServerOptions ResourceServerServices", "ResourceServer.new", "Keywords");
describe("ResourceServerContext", "ResourceServer#authenticate", "Request value");
describe("AuthenticatedContext", "ResourceServer#protect", "Block argument");
describe("DefaultTokenPolicyOptions", "TokenPolicy.new", "Keywords");
describe("Client User ActorClaim TokenConfirmation", "Token.new", "Application records and token attributes");
describe("JwtAccessTokenClaims", "Token#claims", "String-keyed claims");
describe("DirectClientOptions AuthorizationServerEndpoints ClientAuthenticationMethod", "DirectClient.new", "Keywords");
describe("LoginOptions AuthorizationRedirect", "DirectClient#authorize", "Keywords and redirect URL");
describe("Grant GrantOptions GrantSettings grantSettings GrantServices", "Grant.new", "Clock, refresh eligibility and issuance services");
describe("GrantServiceRequirements grantServiceRequirements", "Grant.service_requirements", "Construction-time method requirements");
describe("GenerateTokenRequest generateToken", "Grant#generate_token", "Issue credentials before a store commit");
describe("bindingExtensions TokenRequestBinding", "Grant.binding_extensions", "Verified request binding");
describe("capAtFamilyExpiry", "Grant.cap_at_family_expiry", "Cap expiry before signing");
describe("saveIssuedToken", "Grant.save_issued_token", "Initial storage only");
describe("GenerateAuthorizationCodeOptions", "AuthorizationCodeService#generate_code", "Client, user and scope keywords");
describe("authorizationCodeServiceDefaults AuthorizationCodeServiceDefaultsOptions", "AuthorizationCodeService.new", "Clock and lifetime defaults");
describe("DeviceAuthorizationKey deviceAuthorizationKey", "DeviceAuthorization#key", "Wrapped decision key");
describe("ResourcePolicy ResourcePolicyContext", "AuthorizationServer.new", "resource_policy keyword callback after scope approval");
describe("TokenExchangeContext TokenExchangeEvent", "AuthorizationServer.new", "token_exchange decision and on_exchange observer");
describe("OAuth2Client", "DirectClient", "Shared _OAuth2Client duck type");
describe("VerifyIssuerOptions", "DirectClient#verify_authorization_response_issuer", "Optional trusted browser origin");
describe("BffCallbackError", "Bff.new", "on_callback_error receives the request and a sanitized Error");
describe("AuthorizationCallbackResult", "DirectClient#callback", "Callback result");
describe("AuthorizedRequest", "DirectClient#request", "Request keywords");
describe("PollDeviceTokenOptions", "DirectClient#poll_device_token", "Interval, deadline and delay block");
describe("IntrospectionResult", "DirectClient#introspect", "String-keyed response");
describe("DeviceAuthorizationOptions", "DirectClient#device_authorize", "Keywords");
describe("TokenBundle", "TokenBundle", "Immutable client credentials");
describe("storedTokenBundle StoredTokenBundle", "TokenBundle#stored", "Explicit persistence boundary");
describe("restoreTokenBundle", "TokenBundle.restore", "Restore wrapped credentials");
describe("TokenStorage MemoryTokenStorage", "MemoryTokenStorage", "Single-session storage protocol");
describe("RefreshTokenStorage MemoryRefreshTokenStorage", "MemoryRefreshTokenStorage", "Separate refresh storage protocol");
describe("StoredAuthRequestRecord storedAuthRequestRecord", "AuthRequestRecord.stored", "Explicit persistence boundary");
describe("restoreAuthRequestRecord", "AuthRequestRecord.restore", "Wrap credentials and preserve max_age presence");
describe("AuthRequestStorage AuthRequestRecord", "MemoryAuthRequestStorage#set", "Storage protocol and pending record");
describe("CheckPermissionsOptions CheckPermissionsResult CheckResource", ".check_permissions", "Keywords and answer");
describe("DEFAULT_MAX_RETURN_TO_LENGTH", "DEFAULT_MAX_RETURN_TO_LENGTH", "UTF-16 code units");
describe("safeReturnTo SafeReturnToOptions", ".safe_return_to", "Trusted fallback and max_length");
describe("loginContinuation LoginContinuationOptions", ".login_continuation", "Trusted continuation settings");
describe("createTestSession CreateTestSessionOptions", "Testing::BrowserSession#create", "Wrapped Cookie header");
describe("createAuthenticatedTestSession CreateAuthenticatedTestSessionOptions", "Testing::BrowserSession#authenticate", "Issue through the test token store");
describe("readTestSession", "Testing::BrowserSession#read", "Session fixture snapshot");
describe("forceTokenExpiry", "Testing::BrowserSession#expire", "Age the access token in the browser session");
describe("AuthRequestStorageFactory", "MemoryBrowserRequests#call", "Per-request factory for browser-bound pending sign-ins");
describe("MemoryAuthRequestStorageFactory", "MemoryBrowserRequests.new", "Bounded per BFF and browser");
describe("supportsBackchannelLogout", "Bff.supports_backchannel_logout?", "Check the session store before enabling logout");
describe("HonoAuthorizeHandlerOptions ExpressAuthorizeHandlerOptions", "AuthorizationServer.new", "Login and consent callbacks on the mounted server");
describe("BffClient", "BffClient", "Same-origin client for one user");
describe("BffClientOptions BffEndpoints", "BffClient.new", "Origin and route keywords");
describe("HonoBffResourceServer", "Bff#protect", "Local ResourceServer or AuthorizationServer");
describe("HonoBffPaths", "Bff#paths", "Full local paths mounted directly by Rack");
describe("DEFAULT_PROXY_FORWARD_HEADERS", "Bff::DEFAULT_PROXY_FORWARD_HEADERS", "Default inbound header allowlist");
describe("HonoBffOptions HonoBffProxyOptions HonoBffCookieOptions", "Bff.new", "Rack integration options");
describe("EncryptedCookieSessionStore EncryptedCookieSessionStoreOptions", "BrowserCookies#create", "Stateless session cookies");
describe("EncryptedCookieAuthRequestStorage EncryptedCookieAuthRequestStorageOptions AuthRequestCookieOptions", "BrowserCookies#seal_pending", "Pending requests use a separate derived key");
describe("SessionCookieTooLargeError", "SessionCookieTooLargeError", "Browser storage limit");
describe("sessionStoreMaxAgeMs", "BrowserCookies#max_age", "Lifetime in seconds on both stores");
describe("DEFAULT_SESSION_MAX_AGE_MS", "DEFAULT_SESSION_MAX_AGE_MS", "Default browser session lifetime");
describe("storedSessionData StoredSessionData", "SessionRecord.stored", "Plaintext storage boundary");
describe("restoreSessionData", "SessionRecord.restore", "Rewrap session credentials");
describe("matchesLogout LogoutTokenSubject", "SessionRecord.matches_logout?", "OP session and subject selectors");
describe("BoundedSessionStore", "MemorySessionStore#max_age", "Seconds");
describe("SessionStore SessionData", "MemorySessionStore#create", "Storage protocol and session record");
describe("RefreshLockStore", "MemorySessionStore#with_refresh_lock", "Lease block");
describe("BackchannelLogoutStore BackchannelLogoutSubject", "MemorySessionStore#logout", "Subject and session selectors");
for (const type of ["CombinedTokenReader", "IntrospectionTokenReader", "JwksTokenReader", "MemoryAuthRequestStorage", "MemoryDiscoveryCache", "MemorySessionStore"]) {
  describe(type + "Options", type + ".new", "Keywords");
}
for (const type of ["MemoryAuthorizationCodeService", "MemoryClientService", "MemoryDeviceAuthorizationService", "MemoryTokenStore", "MemoryUserService", "FakeTenant", "TestPasskeyAuthenticator"]) {
  describe(type + "Options", "Testing::" + type + ".new", "Fixture configuration");
}
describe("CreateMemoryAuthorizationServerOptions MemoryAuthorizationServerClientSeed MemoryAuthorizationServerGrants MemoryAuthorizationServerUserSeed", "Testing::MemoryAuthorizationServer.new", "Fixture keywords and seed records");
describe("TestPasskeyAlgorithm TestPasskeyRegisterOptions", "Testing::TestPasskeyAuthenticator#register", "Credential configuration");
describe("TestPasskeyAuthenticateOptions", "Testing::TestPasskeyAuthenticator#authenticate", "Assertion configuration");
describe("TestPasskeyCredential", "Testing::TestPasskeyAuthenticator#credentials", "Credential record");
for (const [name, target] of api) {
  if (!name.startsWith("run") || !name.endsWith("ContractTests")) continue;
  const options = name.slice(3, -5) + "Options";
  describe(options, target.slice("Udibo::OAuth2::".length), "Contract kit fixture arguments");
}
function identity(names: string, target: string, note: string) {
  describe(names, (target.startsWith(".") ? "Identity" : "Identity::") + target, note);
}
for (const name of ["SIGN_IN_LINK_BINDING_PARAM", "DEFAULT_PBKDF2_ITERATIONS", "LEGACY_PBKDF2_ITERATIONS", "PBKDF2_SHA256", "RECOVERY_CODE_LENGTH", "DEFAULT_PASSKEY_ALGORITHMS", "PASSKEY_AMR"]) {
  identity(name, name, "Identity constant");
}
identity("generateSalt", ".generate_salt", "Hexadecimal salt");
describe("classifyIdentifier IdentifierKind", "Text.identifier", "Trimmed identifier and kind");
identity("createIdentifierResolver IdentifierLookups", ".identifier_resolver", "Lookup callbacks");
identity("isRecentlyAuthenticated", ".recently_authenticated?", "Time values and seconds");
identity("supportsSessionListing", ".supports_session_listing?", "Optional capability");
identity("createSignInLinkBinding SignInLinkBinding", ".create_sign_in_link_binding", "Wrapped nonce and public binding");
identity("verifySignInLinkBinding", ".verify_sign_in_link_binding?", "Browser nonce check");
identity("buildTokenUrl", ".token_url", "Wrapped delivery URL");
identity("buildResetUrl", ".reset_url", "Wrapped delivery URL");
identity("buildSignInUrl", ".sign_in_url", "Wrapped delivery URL");
identity("buildUnlockUrl", ".unlock_url", "Wrapped delivery URL");
identity("buildVerificationUrl", ".verification_url", "Wrapped delivery URL");
identity("PasswordPolicy", "PasswordPolicy", "New password validators");
identity("checkPasswordPolicy PasswordPolicyResult", "PasswordPolicy#check", "Policy result");
identity("assertPasswordPolicy", "PasswordPolicy#check!", "Raises weak_password on refusal");
identity("BreachedPasswordOptions breachedPasswordValidator", "BreachedPasswordValidator.new", "Range service adapter");
identity("CaptchaProvider CaptchaOutcome CaptchaVerifyContext CaptchaVerifyResult verifyCaptcha VerifyCaptchaOptions", ".verify_captcha", "Provider protocol and result");
identity("PasswordHashParams", "PasswordHasher.new", "Iteration count");
identity("PasswordIdentityService", "Service", "Password sign-in and migration");
identity("PasswordIdentityServiceOptions IdentityUserStore IdentityEvent IdentityEventHook", "Service.new", "Application services and event callback");
identity("IdentityUser", "Service#sign_up", "Profile record");
identity("IdentityServiceOptions IdentityRateLimiters DeliveryHook DeliveryHooks DeliveryMessage CodeDeliveryHook CodeDeliveryMessage", "MailService.new", "Keywords and delivery callback");
identity("EmailOtpService EmailOtpServiceOptions", "EmailOtpService.new", "Clock, store, limits and delivery policy");
identity("RequestOtpOptions RequestedOtp", "EmailOtpService#request", "Delivery block, id and expiry");
identity("VerifyOtpOptions VerifyOtpResult", "EmailOtpService#verify", "Code and result status");
identity("VerifySignInCodeResult", "MailService#verify_sign_in_code", "Keywords and result");
identity("ConsumeSignInLinkOptions ConsumeSignInLinkResult", "MailService#consume_sign_in_link", "Keywords and result");
identity("UnlockAccountResult", "MailService#unlock_account", "Result");
identity("VerifyEmailInput VerifyEmailResult", "MailService#verify_email", "Arguments and result");
identity("TokenFlowService TokenFlowServiceOptions", "TokenFlowService.new", "Clock and atomic store");
identity("CreatedToken CreateTokenOptions", "TokenFlowService#create", "Wrapped credential and expiry");
identity("ResolvedToken", "TokenFlowService#consume", "Subject and associated data");
identity("TokenStatus", "TokenFlowService#status", "Non-consuming link inspection");
identity("TokenFlowRecord TokenFlowStore TokenPurpose", "MemoryTokenFlowStore#save", "Store protocol and record");
identity("OtpStore OtpRecord", "MemoryOtpStore#create", "Store protocol and record");
identity("AccountLockout", "Lockout", "Lockout service");
identity("AccountLockoutOptions", "Lockout.new", "Keywords");
identity("LockoutStatus", "Lockout#status", "Result");
identity("LockoutStore LockoutRecord", "MemoryLockoutStore#get", "Store protocol and record");
identity("MemoryLockoutStoreOptions", "MemoryLockoutStore.new", "Keywords");
identity("IdentityErrorCode", "Error#code", "Error code");
identity("IdentityErrorOptions", "Error.new", "Exception arguments");
identity("IdentityErrorStatus identityErrorStatus", "Error#status", "Status on exception");
identity("isIdentityError", "Error", "Use is_a?");
identity("RateLimiter", "RateLimiter", "Limiter protocol");
identity("RateLimiterOptions", "RateLimiter.new", "Keywords");
identity("RateLimitStore", "MemoryRateLimitStore", "Store protocol");
identity("RateLimitResult", "RateLimiter#check", "Result");
identity("APPLE_AUDIENCE", "AppleClientSecret::AUDIENCE", "Client assertion audience");
identity("APPLE_CLIENT_SECRET_MAX_TTL_SECONDS", "AppleClientSecret::MAX_TTL", "Maximum seconds");
identity("DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS", "AppleClientSecret::DEFAULT_TTL", "Default seconds");
identity("AppleClientSecretFactory AppleClientSecretOptions createAppleClientSecretFactory", "AppleClientSecret.new", "Callable factory options");
identity("generateAppleClientSecret", "AppleClientSecret#generate", "Wrapped assertion");
identity("HonoIdentityPaths", "Routes::PATHS", "Full local paths");
identity("HonoIdentityCsrfOptions HonoIdentityOptions", "Routes.new", "Origin guard, callbacks and byte limit");
identity("honoIdentityRoutes", "Routes#rack", "Rack 3 browser form adapter");
identity("ExternalProvider ExternalAuthorizationUrlInput", "ExternalAuthFlow.new", "Provider duck type, authorization endpoint and options");
identity("ExternalProfileInput", "ExternalAuthFlow#finish", "Provider callback keywords with wrapped credentials");
identity("OAuth2ProfileMapping OAuth2TokenResult", "ExternalAuthFlow.new", "Profile mapper input and return fields");
identity("ExternalAuthErrorCode", "ExternalError#code", "Error code");
identity("isExternalAuthError", "ExternalError", "Use is_a?");
identity("ExternalAuthFlowOptions OidcProviderOptions GoogleProviderOptions MicrosoftProviderOptions GithubProviderOptions AppleProviderOptions DiscordProviderOptions OAuth2ProviderOptions OAuth2ProfileMapper AzpPolicy", "ExternalAuthFlow.new", "Provider configuration");
identity("storedExternalAuthTransient StoredExternalAuthTransient", "ExternalAuthFlow#stored_transient", "Plain JSON for encrypted storage");
identity("restoreExternalAuthTransient", "ExternalAuthFlow#restore_transient", "Validate and wrap the stored attempt");
identity("DEFAULT_MAX_TRANSIENT_AGE_MS", "ExternalAuthFlow::DEFAULT_MAX_TRANSIENT_AGE_MS", "Pending attempt lifetime");
identity("ExternalAuthStartInput ExternalAuthStartResult ExternalAuthTransient", "ExternalAuthFlow#start", "Keywords and pending sign-in");
identity("ExternalAuthFinishInput ExternalProfile", "ExternalAuthFlow#finish", "Keywords and profile");
identity("buildOtpauthUri OtpauthUriOptions", "Totp#provision", "Provisioning URI");
identity("GeneratedTotpSecret", "Totp.generate", "Wrapped secret");
identity("TotpAlgorithm MfaTotpOptions", "Totp.new", "Algorithm and parameters");
identity("GenerateTotpCodeOptions", "Totp#code", "Time argument");
identity("TotpVerification VerifyTotpCodeOptions", "Totp#verify", "Keywords and result");
identity("GeneratedRecoveryCodes GenerateRecoveryCodesOptions", "RecoveryCodes.generate", "Count and generated codes");
identity("RecoveryCodeVerification VerifyRecoveryCodeOptions", "RecoveryCodes.verify", "Arguments and verification result");
identity("MfaEnrollmentConfirmation", "MfaService#confirm_enrollment", "Result");
identity("MfaEnrollmentStart StartEnrollmentOptions", "MfaService#start_enrollment", "Keywords and result");
identity("MfaEnrollmentStatus", "MfaService#enrollment_status", "Result");
identity("MfaServiceOptions", "MfaService.new", "Keywords");
identity("MfaStore MfaTotpRecord", "MemoryMfaStore#get", "Store protocol and record");
identity("MfaVerification MfaVerifyFailureReason MfaVerifyOptions", "MfaService#verify", "Arguments and verification result");
identity("PasskeyServiceOptions PasskeyAlgorithm PasskeyRelyingParty PasskeyUserVerification", "PasskeyService.new", "Relying party configuration");
identity("PasskeyChallenge PasskeyChallengeStore PasskeyCeremony", "MemoryPasskeyChallengeStore#put", "Store protocol and challenge");
identity("Passkey PasskeyAddResult PasskeyStore", "MemoryPasskeyStore#add", "Store protocol and credential record");
identity("PasskeyUse", "MemoryPasskeyStore#record_use", "Credential update");
identity("StartPasskeyRegistrationOptions PasskeyRegistrationOptions PasskeyUser", "PasskeyService#start_registration", "User keywords and browser options");
identity("StartPasskeyAuthenticationOptions PasskeyAuthenticationOptions", "PasskeyService#start_authentication", "Keywords and browser options");
identity("FinishPasskeyRegistrationOptions PasskeyRegistration PasskeyRegistrationResponse PasskeyRegistrationFailureReason", "PasskeyService#finish_registration", "Browser response and result");
identity("FinishPasskeyAuthenticationOptions PasskeyAuthenticationResponse PasskeyVerification PasskeyVerifyFailureReason", "PasskeyService#finish_authentication", "Browser response and result");
identity("PhcHash", "LegacyVerifier.parse_phc", "Parsed hash");
identity("findLegacyVerifier", "LegacyVerifier.find", "First verifier recognizing the stored format");
identity("Pbkdf2VerifierOptions", "Service.new", "The legacy_verifiers hash key supplies the upgrade event id");
identity("LockoutFailureResult", "Lockout#reserve_attempt", "Count, deadline and lock transition");
identity("SignInFailureReason", "Service#sign_in", "Reason in the sign_in.failed event");
identity("ReplaceCredentialBinding", "Service.new", "Expected imported credential passed to replace_credential as legacy:");
identity("verifyLegacyPassword", "LegacyVerifier#matches?", "Verifier instance");
identity("ListableSessionService", "_ListableSessionService", "RBS protocol");
identity("RevocableSessionService", "_RevocableSessionService", "RBS protocol");
identity("SessionSummary", "session_summary", "RBS record");
identity("SignInCodeFailureReason", "MailService#verify_sign_in_code", "Failure reason in the sign-in event");
describe("ContractTokenStore RotationTokenStore", "Testing::Contracts::_FullStore", "RBS fixture protocol");
describe("CodeExchangeContractServices DeviceCodeExchangeContractServices", "Testing::Contracts::exchange_services", "RBS fixture tuple");
describe("TokenRotationContractServices", "Testing::Contracts.token_rotation", "Clock-aware factory block");
describe("TokenReaderContractFixture", "Testing::Contracts.token_reader", "Clock-aware factory block");
describe("IdentityUserStoreContractFixture IdentityUserContractProfile", "Testing::Contracts.identity_user_store", "Store factory and account records");
describe("ListableSessionServiceContractFixture", "Testing::Contracts.listable_session_service", "Service factory block");
describe("RevocableSessionServiceContractFixture", "Testing::Contracts.revocable_session_service", "Service factory block");
describe("MemoryUserShape", "_User", "RBS protocol");
describe("runTenantContractTests TenantContractFixture TenantContractOptions", "Testing::Contracts.tenant", "One shared suite with an issuer factory");
describe("TenantContractClient", "Testing::FakeTenant#add_client", "Registered by the contract fixture");
describe("TenantContractProfile", "Testing::FakeTenant#add_user", "Profile keyword arguments");
describe("TenantContractMachineClientOptions TenantContractMachinePermission", "Testing::FakeTenant#add_machine_client", "Fixture scopes and permissions");
describe("TenantContractSignInOptions", "Testing::FakeTenant#sign_in_as", "The shared runner tracks continued browsers");
describe("TenantContractTokens", "Testing::Contracts.tenant", "Wire JSON consumed by the shared runner");
describe("TokenRotationBarriers CodeExchangeBarriers DeviceCodeExchangeBarriers", "Testing::Contracts.transactions", "Before and claimed hook with operation symbol");
describe("IdentitySessionContractState", "Testing::Contracts.listable_session_service", "Session state symbols passed to the seed callable");
describe("FakeTenantTokenRequest", "Testing::FakeTenant#issue_access_token", "Registered client, account, organization and scope keywords");
describe("FakeTenantClient", "Testing::FakeTenant#add_client", "Client keywords");
describe("FakeTenantGrant FakeTenantSubject", "Testing::FakeTenant#grant", "Grant and subject keywords");
describe("FakeTenantLinkedAccount", "Testing::FakeTenant#link_account", "Account arguments");
describe("FakeTenantMachinePermission", "Testing::FakeTenant#add_machine_client", "Permission strings");
describe("FakeTenantMembership", "Testing::FakeTenant#add_member", "Membership arguments");
describe("FakeTenantOrganization", "Testing::FakeTenant#add_organization", "Organization keywords");
describe("FakeTenantOrganizationRole", "Testing::FakeTenant#define_role", "Role keywords");
describe("FakeTenantSignIn", "Testing::FakeTenant#sign_in_as", "Sign-in arguments");
describe("FakeTenantUser", "Testing::FakeTenant#add_user", "User keywords");
describe("HonoResourceServerConstructor HonoResourceServer ExpressResourceServerConstructor ExpressResourceServer", "ResourceServer#protect", "Rack request and response via Udibo::OAuth2::Rack, or Rails require_oauth2");
describe("HonoAuthorizationServerConstructor HonoAuthorizationServer ExpressAuthorizationServerConstructor ExpressAuthorizationServer", "Rack::Endpoint.new", "Mount the same server on Rack or Rails");
describe("redactedRequestTarget", ".redacted_request_target", "Drop query values and fragments");
describe("requestLogger", "Rack::RequestLogger.new", "Rack middleware with Logger interface");
describe("HonoRoutesOptions ExpressRoutesOptions", "Rails::Routes#mount_oauth2", "Mount keywords");
describe("HonoAuthenticateUserFn ExpressAuthenticateUserFn", "AuthorizationServer.new", "Login callable");
describe("HonoBffBackchannelOptions HonoBffCsrfOptions", "Bff.new", "Back-channel logout and CSRF keywords");
describe("DpopNonceOptions DpopOptions", "DpopVerifier.new", "Nonce key and replay store");
describe("DpopProofTarget", "Dpop.target", "HTTP proof URI");
describe("createDpopProof DpopProofClaims DpopProof", "Dpop.proof", "Proof keywords and wrapped compact JWT");
describe("generateDpopKey", "SigningKey.generate", "Dedicated ES256 key");
describe("DpopKey", "SigningKey", "Dedicated ES256 key");
describe("DPOP_SIGNING_ALGORITHMS", "Dpop::SIGNING_ALGORITHMS", "Proof algorithms");
describe("AuthorizationCodeGrantOptions ClientCredentialsGrantOptions RefreshTokenGrantOptions PasswordGrantOptions DeviceAuthorizationGrantOptions TokenExchangeGrantOptions", "AuthorizationServer.new", "Server-level grant switches and service keywords");
describe("TokenTypeHint", "DirectClient#introspect", "Token type hint keyword");
describe("BaseLoginOptions LoginRedirect", "DirectClient#authorize", "Authorization keywords and URL");
describe("BaseOptions", "DirectClient.new", "Client keywords");
describe("LogoutOptions LogoutRedirect", "DirectClient#logout", "Registered return URI and wrapped redirect");
describe("UserInfoClaims", "DirectClient#user", "Verified string-keyed claims");
describe("SessionState", "DirectClient::session_state", "RBS record");
describe("SIGNED_OUT", "DirectClient::SIGNED_OUT", "Frozen session snapshot");
describe("AuthenticatedEvent ErrorEvent LoggedOutEvent OAuth2ClientEvent TokenRefreshedEvent", "DirectClient::event", "RBS event union");
describe("OAuth2ClientEventListener", "DirectClient#subscribe", "Listener block with unsubscribe callable");
describe("ExchangeOptions", "DirectClient#exchange_authorization_code", "Pending storage keyword and configured redirect URI");
describe("RefreshExchangeOptions", "DirectClient#exchange_refresh_token", "Previous verified bundle");
describe("ExchangeResult", "DirectClient::exchange_result", "RBS record with wrapped credentials");
const platform = new Map<string, string>();
function platformOnly(names: string, reason: string) {
  for (const name of names.split(/\s+/)) platform.set(name, reason);
}
platformOnly("IndexedDBRefreshTokenStorage IndexedDBRefreshTokenStorageOptions SessionStorageAuthRequestStorage SessionStorageAuthRequestStorageOptions", "Browser JavaScript");
platformOnly("ExternalConnection ExternalConnectionProvider ExternalTokens", "Not ported yet ([#1949](https://github.com/udibo/oauth2/issues/1949))");
platformOnly("toArrayBuffer", "Ruby uses binary strings");
platformOnly("OAuth2Types UncheckedServices ServedBy", "TypeScript generics");
platformOnly("ExpressMiddleware ExpressNextFunction ExpressRequest ExpressResponse HonoResourceServerVariables OAUTH2_CONTEXT_KEY", "Framework-specific JS request plumbing");
const symbols = publicSymbols(fileURLToPath(new URL("../../typescript/", import.meta.url)));
const lines = [
  "# TypeScript to Ruby exports", "",
  "Regenerate with `node scripts/export-map.ts`. Every reference export needs a Ruby mapping or a platform-specific reason.", "",
  "| Entry | TypeScript | Ruby |", "| --- | --- | --- |",
];
for (const name of [...api.keys(), ...platform.keys()]) {
  if (!symbols.some((s) => s.name === name)) throw Error("Unknown export " + name);
}
for (const { name, specifier } of symbols) {
  const key = name.replace(/^ExpressBff/, "HonoBff");
  const target = api.get(key);
  const status = target ? "`" + target + "`" + (notes.has(key) ? " (" + notes.get(key) + ")" : "") : platform.get(key) ?? (specifier.includes("/react") ? "Browser only" : "Pending");
  if (status === "Pending") throw Error("Unmapped TypeScript export " + name);
  lines.push("| `" + specifier + "` | `" + name + "` | " + status + " |");
}
const path = new URL("../EXPORTS.md", import.meta.url);
const result = lines.join("\n") + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(path, "utf8") !== result) throw Error("Stale Ruby export map");
} else {
  writeFileSync(path, result);
}
