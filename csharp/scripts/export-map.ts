import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols } from "../../typescript/scripts/_exports.ts";

const symbols = publicSymbols(fileURLToPath(new URL("../../typescript/", import.meta.url)));
const mapped = new Map([["Scope", "Scope"], ["ManualClock", "Testing.ManualClock"]]);
const members = new Map([
  ["SECRET_PLACEHOLDER", "Secret.Placeholder"], ["encodeBasicAuth", "BasicAuth.Encode"],
  ["tryParseBasicAuth", "BasicAuth.ParseOrNull"], ["generateCodeChallenge", "Pkce.Challenge"],
  ["generateCodeVerifier", "Pkce.GenerateVerifier"], ["verifyCodeChallenge", "Pkce.Verify"],
  ["validateCodeVerifier", "Pkce.IsValidVerifier"],
]);
mapped.set("localAuthServerFetch", "Testing.LocalHttpMessageHandler");
for (const name of ["createMemoryAuthorizationServer", "MemoryAuthorizationServerHarness"]) mapped.set(name, "Testing.MemoryAuthorizationServer<TClient, TUser>");
for (const name of ["CreateMemoryAuthorizationServerOptions", "MemoryAuthorizationServerClientSeed", "MemoryAuthorizationServerUserSeed", "MemoryAuthorizationServerGrants"]) mapped.set(name, "Testing.MemoryAuthorizationServerOptions<TClient, TUser>");
mapped.set("CreateTestSessionOptions", "SessionData");
mapped.set("CreateAuthenticatedTestSessionOptions", "Testing.BffTestSessions");
members.set("createTestSession", "Testing.BffTestSessions.CreateAsync");
members.set("createAuthenticatedTestSession", "Testing.BffTestSessions.CreateAuthenticatedAsync");
members.set("forceTokenExpiry", "Testing.BffTestSessions.ForceTokenExpiryAsync");
members.set("readTestSession", "Testing.BffTestSessions.ReadAsync");
mapped.set("createFakeTenant", "Testing.FakeTenant");
mapped.set("FakeTenant", "Testing.FakeTenant");
mapped.set("FakeTenantClient", "Testing.FakeTenantClient");
mapped.set("FakeTenantOptions","Testing.FakeTenant");
mapped.set("TenantContractClient","Testing.FakeTenantClient");
mapped.set("TenantContractTokens","Testing.FakeTenantTokens");
for(const name of ["TenantContractFixture","TenantContractOptions"])mapped.set(name,"Testing.Contracts.ITenantContractFixture");
for(const [name,method] of Object.entries({TenantContractMachineClientOptions:"AddMachineClientAsync",TenantContractMachinePermission:"AddMachineClientAsync",TenantContractProfile:"AddUserAsync",TenantContractSignInOptions:"SignInAsync"}))members.set(name,"Testing.Contracts.ITenantContractFixture."+method);
for (const [name, method] of Object.entries({FakeTenantGrant:"GrantResource", FakeTenantSubject:"GrantResource", FakeTenantLinkedAccount:"LinkAccount", FakeTenantMachinePermission:"AddMachineClient", FakeTenantMembership:"AddMember", FakeTenantOrganization:"AddOrganization", FakeTenantOrganizationRole:"AddRole", FakeTenantSignIn:"SignInAsync", FakeTenantUser:"AddUser"})) members.set(name, "Testing.FakeTenant."+method);
mapped.set("Secret", "Secret");
mapped.set("OAuth2Error", "OAuth2Exception");
mapped.set("OAuth2ErrorCode", "ErrorCode");
mapped.set("OAuth2ErrorOptions", "OAuth2ErrorOptions");
mapped.set("TokenTypeHint", "TokenTypeHint");
members.set("toOAuth2Error", "OAuth2Exception.FromException");
members.set("deriveSealKey", "SealKey.Derive");
members.set("seal", "SealKey.Seal");
members.set("unseal", "SealKey.Unseal");
members.set("signJwt", "JwsKey.Sign");
members.set("verifyJwt", "JwsKey.Verify");
members.set("importSigningKeyJwk", "SigningKey.Import");
members.set("generateSigningKey", "SigningKey.Generate");
members.set("exportSigningKeyJwk", "SigningKey.ExportPrivate");
mapped.set("SigningKey","SigningKey");
for(const name of ["SigningKeyProvider","StaticSigningKeyProvider","RotatingSigningKeyProvider","RotatingSigningKeyProviderOptions"])mapped.set(name,"SigningKeys");
mapped.set("BasicAuth", "BasicAuth");
mapped.set("IdentifierKind", "Identity.IdentifierKind");
for(const type of ["PasswordHashParams","PasswordCredential","PasswordIdentityService","PasswordPolicy","PasswordPolicyResult"])mapped.set(type,"Identity."+type);
mapped.set("PasswordHasher","Identity.IPasswordHasher");
members.set("hashPassword","PasswordDerivation.Pbkdf2");
members.set("verifyPassword","Identity.PasswordIdentityService.VerifyAsync");
members.set("generateSalt","Identity.PasswordIdentityService.GenerateSalt");
members.set("assertPasswordPolicy","Identity.PasswordPolicy.AssertAsync");
members.set("checkPasswordPolicy","Identity.PasswordPolicy.CheckAsync");
mapped.set("IdentityService","Identity.IdentityService<TUser>");
mapped.set("IdentityServiceOptions","Identity.IdentityServiceOptions<TUser>");
mapped.set("IdentityUserStore","Identity.IIdentityUserStore<TUser>");
mapped.set("IdentityUser","IUser");
for(const type of ["SignInLinkBinding","DeliveryMessage"])mapped.set(type,"Identity."+type);
for(const type of ["ConsumeSignInLinkResult","UnlockAccountResult","VerifyEmailResult"])mapped.set(type,"Identity.LinkResult");
mapped.set("DeliveryHooks","Identity.IdentityMail");
members.set("createSignInLinkBinding","Identity.SignInLinkBinding.Create");
members.set("verifySignInLinkBinding","Identity.SignInLinkBinding.Verify");
for(const method of ["buildResetUrl","buildUnlockUrl","buildSignInUrl","buildVerificationUrl"])members.set(method,"Identity.DeliveryMessage.BuildUrl");
members.set("buildTokenUrl","Identity.DeliveryMessage.BuildTokenUrl");
for(const type of ["CodeDeliveryMessage","OtpRecord","RequestedOtp","MemoryOtpStore","EmailOtpService","VerifyOtpResult"]) mapped.set(type,"Identity."+type);
mapped.set("OtpStore","Identity.IOtpStore");
mapped.set("SessionSummary","Identity.SessionSummary");
for(const type of ["TokenPurpose","CreatedToken","TokenFlowRecord","TokenFlowService","MemoryTokenFlowStore","TokenStatus"])mapped.set(type,"Identity."+type);
mapped.set("TokenFlowStore","Identity.ITokenFlowStore");
for(const type of ["MemoryMfaStore","MfaEnrollmentConfirmation","MfaEnrollmentStart","MfaEnrollmentStatus","MfaService","MfaTotpRecord","MfaVerification"]) mapped.set(type,"Identity."+type);
mapped.set("MfaStore","Identity.IMfaStore");
mapped.set("MfaServiceOptions","Identity.MfaOptions");
mapped.set("MfaTotpOptions","Identity.MfaOptions");
mapped.set("MfaVerifyOptions","Identity.MfaMethod");
mapped.set("MfaStoreContractOptions","Testing.Contracts.MfaFixture");
members.set("runMfaStoreContractTests","Testing.Contracts.MfaContracts.Cases");
for(const type of ["CaptchaOutcome","CaptchaProvider","CaptchaVerifyContext","CaptchaVerifyResult","BreachedPasswordOptions"]) mapped.set(type,"Identity."+type);
members.set("verifyCaptcha","Identity.Captcha.VerifyAsync");
mapped.set("breachedPasswordValidator","Identity.BreachedPasswordValidator");
for(const type of ["ExternalAuthErrorCode","ExternalAuthTransient","StoredExternalAuthTransient","ExternalProfile","ExternalAuthFlow","ExternalAuthStartResult","OAuth2ProfileMapper","OAuth2TokenResult","OAuth2ProfileMapping","OAuth2ProviderOptions"]) mapped.set(type,"Identity."+type);
mapped.set("ExternalAuthError","Identity.ExternalAuthException");
mapped.set("ExternalProvider","Identity.IExternalProvider");
mapped.set("GithubProviderOptions","Identity.SocialProviderOptions");
mapped.set("DiscordProviderOptions","Identity.SocialProviderOptions");
members.set("githubProvider","Identity.ExternalProviders.GitHub");
members.set("discordProvider","Identity.ExternalProviders.Discord");
mapped.set("oidcProvider","Identity.OidcProvider");
mapped.set("OidcProviderOptions","Identity.OidcProviderOptions");
mapped.set("AzpPolicy","Identity.AzpPolicy");
mapped.set("GoogleProviderOptions","Identity.SocialProviderOptions");
members.set("googleProvider","Identity.ExternalProviders.Google");
for(const type of ["AppleProviderOptions","AppleClientSecretOptions","AppleClientSecretFactory"]) mapped.set(type,"Identity."+type);
members.set("appleProvider","Identity.ExternalProviders.Apple");
mapped.set("createAppleClientSecretFactory","Identity.AppleClientSecretFactory");
members.set("generateAppleClientSecret","Identity.AppleClientSecretFactory.GenerateAsync");
mapped.set("oauth2Provider","Identity.OAuth2Provider");
members.set("storedExternalAuthTransient","Identity.ExternalAuthTransient.ToStored");
members.set("restoreExternalAuthTransient","Identity.StoredExternalAuthTransient.Restore");
mapped.set("OtpStoreContractOptions","Testing.Contracts.OtpFixture");
members.set("runOtpStoreContractTests","Testing.Contracts.OtpContracts.Cases");
mapped.set("TokenFlowStoreContractOptions","Testing.Contracts.TokenFlowFixture");
members.set("runTokenFlowStoreContractTests","Testing.Contracts.TokenFlowContracts.Cases");
mapped.set("ResolvedToken","Identity.TokenStatus.Valid");
mapped.set("IdentitySessionContractState","Testing.Contracts.IdentitySessionState");
for(const type of ["ListableSessionServiceContractFixture","RevocableSessionServiceContractFixture"]) mapped.set(type,"Testing.Contracts.IIdentitySessionFixture");
members.set("runListableSessionServiceContractTests","Testing.Contracts.IdentitySessionContracts.Listing");
members.set("runRevocableSessionServiceContractTests","Testing.Contracts.IdentitySessionContracts.Revocation");
mapped.set("ListableSessionService","Identity.IListableSessionService");
mapped.set("RevocableSessionService","Identity.IRevocableSessionService");
mapped.set("supportsSessionListing","Identity.IListableSessionService");
members.set("isRecentlyAuthenticated","Identity.IdentitySessions.IsRecentlyAuthenticated");
mapped.set("IdentityUserContractProfile","Testing.Contracts.IdentityUserProfile");
mapped.set("IdentityUserStoreContractFixture","Testing.Contracts.IIdentityUserFixture<TUser>");
members.set("runIdentityUserStoreContractTests","Testing.Contracts.IdentityUserContracts.Cases");
mapped.set("IdentityEvent","Identity.IdentityEvent");
mapped.set("PhcHash","Identity.PhcHash");
mapped.set("LegacyPasswordVerifier","Identity.ILegacyPasswordVerifier");
members.set("findLegacyVerifier","Identity.LegacyPasswordVerifier.Find");
members.set("verifyLegacyPassword","Identity.LegacyPasswordVerifier.VerifyLegacyPasswordAsync");
members.set("pbkdf2Verifier","Identity.LegacyPasswordVerifier.Pbkdf2");
members.set("parsePhc","Identity.PhcHash.Parse");
mapped.set("PasswordNotCheckedError","Identity.PasswordNotCheckedException");
mapped.set("IdentityError","Identity.IdentityException");
mapped.set("IdentityErrorCode","Identity.IdentityErrorCode");
members.set("identityErrorStatus","Identity.IdentityException.StatusFor");
for(const type of ["LockoutRecord","LockoutStatus","DefaultAccountLockout","MemoryLockoutStore"])mapped.set(type,"Identity."+type);
mapped.set("LockoutStore","Identity.ILockoutStore");
mapped.set("RateLimitStoreContractOptions","Testing.Contracts.RateLimitFixture");
members.set("runRateLimitStoreContractTests","Testing.Contracts.RateLimitContracts.Cases");
for(const type of ["DefaultRateLimiter","MemoryRateLimitStore","RateLimitResult"])mapped.set(type,"Identity."+type);
mapped.set("RateLimiter","Identity.IRateLimiter");
mapped.set("RateLimitStore","Identity.IRateLimitStore");
mapped.set("LockoutStoreContractOptions","Testing.Contracts.LockoutFixture");
members.set("runLockoutStoreContractTests","Testing.Contracts.LockoutContracts.Cases");
mapped.set("AccountLockout","Identity.IAccountLockout");
mapped.set("LockoutFailureResult","Identity.LockoutStatus");
mapped.set("TotpAlgorithm","Identity.TotpAlgorithm");
mapped.set("GeneratedRecoveryCodes","Identity.RecoveryCodes");
members.set("buildOtpauthUri","Identity.Totp.BuildEnrollmentUri");
members.set("decodeTotpSecret","Identity.Totp.DecodeSecret");
members.set("generateTotpSecret","Identity.Totp.GenerateSecret");
members.set("generateTotpCode","Identity.Totp.GenerateCode");
members.set("verifyTotpCode","Identity.Totp.Verify");
members.set("generateRecoveryCodes","Identity.RecoveryCodes.Generate");
members.set("hashRecoveryCode","Identity.RecoveryCodes.Hash");
members.set("normalizeRecoveryCode","Identity.RecoveryCodes.Normalize");
members.set("verifyRecoveryCode","Identity.RecoveryCodes.Verify");
mapped.set("Client", "IClient");
mapped.set("Token", "Token<TClient, TUser>");
mapped.set("RefreshToken", "RefreshToken<TClient, TUser>");
mapped.set("TokenReader", "ITokenReader<TClient, TUser>");
mapped.set("TokenStore", "ITokenStore<TClient, TUser>");
mapped.set("AuthorizationCodeTokenStore", "IAuthorizationCodeTokenStore<TClient, TUser>");
mapped.set("DeviceCodeTokenStore", "IDeviceCodeTokenStore<TClient, TUser>");
mapped.set("RefreshTokenStore", "IRefreshTokenStore<TClient, TUser>");
mapped.set("MemoryTokenStore", "Testing.MemoryTokenStore<TClient, TUser>");
mapped.set("MemoryTokenStoreOptions", "Testing.MemoryTokenStore<TClient, TUser>");
for (const name of ["TokenBundle","StoredTokenBundle","MemoryTokenStorage","MemoryRefreshTokenStorage"]) mapped.set(name,name);
mapped.set("RefreshTokenStorage","IRefreshTokenStorage");
mapped.set("TokenStorage","ITokenStorage");
members.set("storedTokenBundle","TokenBundle.ToStored");
members.set("restoreTokenBundle","StoredTokenBundle.Restore");
for (const name of ["AuthorizationCallbackResult","DirectClient","DirectClientOptions","LoginOptions","AuthorizationRedirect"]) mapped.set(name,name);
mapped.set("DeviceAuthorizationResponse","DeviceAuthorizationResponse");
for (const name of ["CombinedTokenReader","JwksTokenReader","IntrospectionTokenReader"]) mapped.set(name,name+"<TClient, TUser>");
mapped.set("JwksTokenReaderOptions","JwksTokenReaderOptions");
mapped.set("IntrospectionTokenReaderOptions","IntrospectionTokenReaderOptions");
for (const name of ["AuthenticatedContext","ResourceServer"]) mapped.set(name,name+"<TClient, TUser>");
for (const name of ["Authorization","RequireConditions","ResourceServerOptions"]) mapped.set(name,name);
mapped.set("DpopKey","DpopKey");
mapped.set("DpopProof","DpopProof");
mapped.set("DpopProofTarget","DpopTarget");
mapped.set("DpopProofClaims","DpopTarget");
mapped.set("DpopOptions","DpopVerifier");
mapped.set("DpopReplayStore","IDpopReplayStore");
mapped.set("MemoryDpopReplayStore","MemoryDpopReplayStore");
mapped.set("DpopNonceOptions","IDpopNoncePolicy");
members.set("generateDpopKey","DpopKey.Generate");
members.set("createDpopProof","DpopKey.CreateProof");
members.set("verifyDpopProof","DpopVerifier.VerifyAsync");
mapped.set("AuthorizationServerEndpoints","AuthorizationServerEndpoints");
mapped.set("ENDPOINT_METHODS","ServerEndpoint");
mapped.set("ENDPOINT_PATHS","ServerEndpoint");
members.set("AuthorizationServerMetadata","AuthorizationServer<TClient, TUser>.Metadata");
mapped.set("MemoryDiscoveryCacheOptions","MemoryDiscoveryCache");
mapped.set("AuthRequestRecord","AuthRequestRecord");
mapped.set("StoredAuthRequestRecord","StoredAuthRequestRecord");
mapped.set("AuthRequestStorage","IAuthRequestStorage");
mapped.set("MemoryAuthRequestStorage","MemoryAuthRequestStorage");
mapped.set("MemoryAuthRequestStorageOptions","MemoryAuthRequestStorage");
members.set("storedAuthRequestRecord","AuthRequestRecord.ToStored");
members.set("restoreAuthRequestRecord","StoredAuthRequestRecord.Restore");
mapped.set("TokenPolicy", "ITokenPolicy<TClient, TUser>");
mapped.set("TokenGenerator", "ITokenGenerator<TClient, TUser>");
mapped.set("defaultTokenPolicy", "DefaultTokenPolicy<TClient, TUser>");
mapped.set("DefaultTokenPolicyOptions", "DefaultTokenPolicy<TClient, TUser>");
mapped.set("opaqueTokenGenerator", "OpaqueTokenGenerator<TClient, TUser>");
mapped.set("ScopeDecision", "ScopeDecision");
mapped.set("TokenConfirmation", "TokenConfirmation");
mapped.set("AccessTokenExtensions", "AccessTokenExtensions");
mapped.set("AccessTokenRequest", "AccessTokenRequest<TClient, TUser>");
mapped.set("RefreshTokenRequest", "RefreshTokenRequest<TClient, TUser>");
mapped.set("DeviceAuthorization", "DeviceAuthorization<TClient, TUser>");
mapped.set("DeviceAuthorizationKey", "DeviceAuthorizationKey");
mapped.set("DeviceAuthorizationService", "IDeviceAuthorizationService<TClient, TUser>");
mapped.set("MemoryDeviceAuthorizationService", "Testing.MemoryDeviceAuthorizationService<TClient, TUser>");
members.set("deviceAuthorizationKey", "DeviceAuthorizationKey.From");
mapped.set("TokenExchangeContractOptions","Testing.Contracts.BindingFixture<TClient, TUser>");
mapped.set("DpopTokenStorageContractOptions","Testing.Contracts.BindingFixture<TClient, TUser>");
members.set("runCodeExchangeContractTests","Testing.Contracts.ExchangeContracts.Codes");
members.set("runDeviceCodeExchangeContractTests","Testing.Contracts.ExchangeContracts.Devices");
for (const prefix of ["CodeExchange","DeviceCodeExchange"]) {
  mapped.set(prefix+"ContractOptions","Testing.Contracts.ExchangeFixture<TClient, TUser, TService, TStore>");
  mapped.set(prefix+"ContractServices","Testing.Contracts.ExchangeHandle<TService, TStore>");
}
members.set("runAuthRequestStorageContractTests","Testing.Contracts.AuthRequestContracts.Cases");
mapped.set("AuthRequestStorageContractOptions","Testing.Contracts.AuthRequestFixture");
members.set("runDpopReplayStoreContractTests","Testing.Contracts.DpopReplayContracts.Cases");
mapped.set("DpopReplayStoreContractOptions","Testing.Contracts.DpopReplayFixture");
members.set("runTokenRotationContractTests","Testing.Contracts.RotationContracts.Cases");
mapped.set("TokenRotationContractOptions","Testing.Contracts.RotationFixture<TClient, TUser>");
mapped.set("TokenRotationContractServices","Testing.Contracts.RotationHandle<TClient, TUser>");
members.set("runTokenExchangeContractTests","Testing.Contracts.TokenContracts.Exchanges");
members.set("runDpopTokenStorageContractTests","Testing.Contracts.TokenContracts.SenderBindings");
members.set("runTokenReaderContractTests","Testing.Contracts.TokenContracts.Readers");
members.set("runTokenStoreContractTests","Testing.Contracts.TokenContracts.Stores");
mapped.set("TokenReaderContractFixture","Testing.Contracts.TokenReaderFixture<TClient, TUser>");
mapped.set("TokenStoreContractOptions","Testing.Contracts.TokenStoreFixture<TClient, TUser>");
members.set("runTokenPolicyContractTests","Testing.Contracts.IssuanceContracts.Policies");
members.set("runTokenGeneratorContractTests","Testing.Contracts.IssuanceContracts.Generators");
members.set("runDeviceAuthorizationServiceContractTests","Testing.Contracts.DeviceContracts.Cases");
mapped.set("AuthorizationCode", "AuthorizationCode<TClient, TUser>");
mapped.set("ActorClaim", "ActorClaim");
mapped.set("AuthenticationContext", "AuthenticationContext");
mapped.set("AuthorizationCodeService", "IAuthorizationCodeService<TClient, TUser>");
mapped.set("MemoryAuthorizationCodeService", "Testing.MemoryAuthorizationCodeService<TClient, TUser>");
members.set("runAuthorizationCodeServiceContractTests", "Testing.Contracts.AuthorizationCodeContracts.Cases");
mapped.set("ClientAuthenticationMethod", "ClientAuthenticationMethod");
mapped.set("AuthenticatedClient", "AuthenticatedClient<TClient>");
for (const name of ["AuthorizationServer", "AuthorizationServerOptions"]) mapped.set(name,name+"<TClient, TUser>");
mapped.set("AuthorizationServerServices","AuthorizationServices<TClient, TUser>");
mapped.set("EndSessionContext","EndSessionContext<TClient>");
mapped.set("EndSessionResult","EndSessionResult");
members.set("EndSessionFn","AuthorizationServerOptions<TClient, TUser>.EndSessionAsync");
mapped.set("DeviceAuthorizationGrant","DeviceAuthorizationGrant");
mapped.set("DeviceAuthorizationGrantOptions","DeviceAuthorizationGrant");
mapped.set("DeviceAuthorizationGrantServices","AuthorizationServices<TClient, TUser>");
mapped.set("jwtTokenGenerator","JwtTokenGenerator<TClient, TUser>");
mapped.set("JwtTokenGeneratorOptions","JwtTokenGeneratorOptions<TClient, TUser>");
mapped.set("TokenExchangeGrant","TokenExchangeGrant<TClient, TUser>");
mapped.set("TokenExchangeGrantOptions","TokenExchangeGrant<TClient, TUser>");
mapped.set("TokenExchangeGrantServices","AuthorizationServices<TClient, TUser>");
mapped.set("TokenExchangeContext","TokenExchangeContext<TClient, TUser>");
mapped.set("TokenExchangeEvent","TokenExchangeEvent<TClient, TUser>");
mapped.set("LogoutTokenSubject","LogoutTokenSubject");
mapped.set("Grant","ExtensionGrant<TClient, TUser>");
mapped.set("GrantOptions","ExtensionGrant<TClient, TUser>");
mapped.set("GrantServices","AuthorizationServices<TClient, TUser>");
mapped.set("AuthorizationServerGrants","AuthorizationServerOptions<TClient, TUser>");
mapped.set("PasswordGrant","PasswordGrant");
mapped.set("PasswordGrantOptions","PasswordGrant");
mapped.set("PasswordGrantServices","AuthorizationServices<TClient, TUser>");
mapped.set("RefreshTokenGrant","RefreshTokenGrant");
mapped.set("RefreshTokenGrantOptions","RefreshTokenGrant");
mapped.set("RefreshTokenGrantServices","AuthorizationServices<TClient, TUser>");
mapped.set("TokenReuseEvent","TokenReuseEvent<TClient, TUser>");
for(const name of ["AuthorizeAuthenticationRequest","AuthenticationRequest"]) mapped.set(name,"AuthorizeAuthenticationRequest<TClient>");
members.set("satisfiesAuthenticationRequest","AuthorizeAuthenticationRequest<TClient>.IsSatisfiedBy");
members.set("AuthenticateUserFn","AuthorizationServices<TClient, TUser>.AuthenticateUserAsync");
members.set("HandleConsentFn","AuthorizationServices<TClient, TUser>.HandleConsentAsync");
mapped.set("RotatedOutRevocationEvent","RotatedOutRevocationEvent<TClient, TUser>");
mapped.set("ClientCredentialsGrant","ClientCredentialsGrant");
mapped.set("AuthorizationCodeGrant","AuthorizationCodeGrant");
mapped.set("ResourcePolicy","ResourcePolicy<TClient, TUser>");
mapped.set("ClientCredentials","ClientCredentials");
members.set("authenticateRequestClient","ClientCredentials.AuthenticateAsync");
mapped.set("ClientService", "IClientService<TClient, TUser>");
mapped.set("UserService", "IUserService<TUser>");
mapped.set("MemoryUserService", "Testing.MemoryUserService<TUser>");
mapped.set("MemoryClientService", "Testing.MemoryClientService<TClient, TUser>");
members.set("runClientServiceContractTests", "Testing.Contracts.AccountContracts.Clients");
members.set("runUserServiceContractTests", "Testing.Contracts.AccountContracts.Users");
mapped.set("DiscoveryCache", "IDiscoveryCache");
mapped.set("DiscoveryCacheEntry", "DiscoveryCacheEntry");
mapped.set("MemoryDiscoveryCache", "MemoryDiscoveryCache");
members.set("runDiscoveryCacheContractTests", "Testing.Contracts.DiscoveryCacheContracts.Cases");
mapped.set("User", "IUser");
mapped.set("AccessTokenFormat", "AccessTokenFormat");
mapped.set("SigningAlgorithm", "SigningAlgorithm");
members.set("classifyIdentifier", "Identity.Identifiers.Classify");
members.set("isRedirectUriPattern", "RedirectUris.IsPattern");
members.set("matchRedirectUri", "RedirectUris.Match");
members.set("checkRedirectUriPattern", "RedirectUris.CheckPattern");
members.set("isPublicSuffix", "PublicSuffixList.IsPublicSuffix");
mapped.set("RedirectUriPatternRule", "RedirectUriPatternRule");
mapped.set("RedirectUriPatternViolation", "RedirectUriPatternViolation");
mapped.set("HonoIdentityOptions", "Identity.IdentityRouteOptions<TUser>");
mapped.set("HonoIdentityCsrfOptions", "Identity.IdentityRouteOptions<TUser>");
members.set("honoIdentityRoutes", "AspNetCore.IdentityRouting.MapUdiboOAuth2Identity");
for (const type of ["Passkey", "PasskeyChallenge", "PasskeyUse", "PasskeyAddResult", "MemoryPasskeyStore", "MemoryPasskeyChallengeStore"]) mapped.set(type, "Identity." + type);
for (const type of ["PasskeyStore", "PasskeyChallengeStore"]) mapped.set(type, "Identity.I" + type);
for (const type of ["PasskeyStoreContractOptions", "PasskeyChallengeStoreContractOptions"]) mapped.set(type, "Testing.Contracts.PasskeyFixture<T>");
members.set("runPasskeyStoreContractTests", "Testing.Contracts.PasskeyContracts.Credentials");
members.set("runPasskeyChallengeStoreContractTests", "Testing.Contracts.PasskeyContracts.Challenges");
for (const type of ["PasskeyAlgorithm","PasskeyCeremony","PasskeyRelyingParty","PasskeyService","PasskeyServiceOptions","PasskeyUser"]) mapped.set(type,"Identity."+type);
for (const type of ["PasskeyRegistration","PasskeyVerification"]) mapped.set(type,"Identity.PasskeyResult");
for (const type of ["PasskeyVerifyFailureReason","PasskeyRegistrationFailureReason"]) mapped.set(type,"Identity.PasskeyFailure");
members.set("DEFAULT_PASSKEY_ALGORITHMS","Identity.PasskeyServiceOptions.Algorithms");
members.set("PASSKEY_AMR","Identity.PasskeyService.AuthenticationMethodReference");
members.set("PasskeyUserVerification","Identity.PasskeyServiceOptions.RequireUserVerification");
for (const action of ["Authentication","Registration"]) {
  members.set("Passkey"+action+"Options","Identity.PasskeyCeremony.Options");
  members.set("Passkey"+action+"Response","Identity.PasskeyService.Finish"+action+"Async");
  for (const verb of ["Start","Finish"]) members.set(verb+"Passkey"+action+"Options","Identity.PasskeyService."+verb+action+"Async");
}
mapped.set("TestPasskeyAlgorithm","Identity.PasskeyAlgorithm");
for (const type of ["TestPasskeyAuthenticateOptions","TestPasskeyAuthenticator","TestPasskeyAuthenticatorOptions","TestPasskeyCredential","TestPasskeyRegisterOptions"]) mapped.set(type,"Testing."+type);
members.set("checkPermissions","PermissionChecker.CheckPermissionsAsync");
for (const type of ["CheckResource","CheckPermissionsOptions","CheckPermissionsResult"]) mapped.set(type,type);
mapped.set("SessionState", "BffSessionState");
mapped.set("BffCallbackError", "BffCallbackError");
mapped.set("SessionCookieTooLargeError", "SessionCookieTooLargeException");
mapped.set("HonoBffPaths", "BffPaths");
mapped.set("HonoBffProxyOptions","BffProxyOptions");
mapped.set("HonoBffBackchannelOptions", "BffBackchannelOptions");
mapped.set("HonoBff","Bff");
for (const type of ["HonoBffOptions","HonoBffCsrfOptions"]) mapped.set(type,"BffOptions");
for (const type of ["AuthRequestCookieOptions","HonoBffCookieOptions"]) mapped.set(type,"BffCookieOptions");
mapped.set("EncryptedCookieAuthRequestStorage","EncryptedCookieAuthRequestStorage");
members.set("encryptedCookieAuthRequestStorage","EncryptedCookieAuthRequestStorage.ForRequest");
for(const type of ["SessionData","StoredSessionData","EncryptedCookieSessionStore"]) mapped.set(type,type);
for(const type of ["SessionStore","BoundedSessionStore"]) mapped.set(type,"I"+type);
members.set("storedSessionData","SessionData.ToStored");
members.set("restoreSessionData","StoredSessionData.Restore");
mapped.set("MemorySessionStore","MemorySessionStore");
for(const type of ["RefreshLease","RefreshLockStore","BackchannelLogoutStore"]) mapped.set(type,"I"+type);
members.set("matchesLogout","LogoutCriteria.Matches");
mapped.set("SessionStoreContractOptions","Testing.Contracts.SessionStoreFixture");
members.set("runSessionStoreContractTests","Testing.Contracts.SessionStoreContracts.Cases");
// OAuth2Exception carries the code as data. Check the exact static member for
// each TypeScript exception so a newly added error needs an explicit mapping.
for (const code of [
  "AccessDenied", "AccountSelectionRequired", "AuthorizationPending", "ConsentRequired",
  "ExpiredToken", "InsufficientPermissions", "InsufficientScope", "InteractionRequired",
  "InvalidClient", "InvalidDpopProof", "InvalidGrant", "InvalidRequest", "InvalidScope",
  "InvalidTarget", "InvalidToken", "LoginRequired", "RequestNotSupported",
  "RequestUriNotSupported", "Server", "SlowDown", "TemporarilyUnavailable",
  "UnauthorizedClient", "UnsupportedGrantType", "UnsupportedResponseType",
  "UnsupportedTokenType", "UseDpopNonce",
]) members.set(code + "Error", "ErrorCode." + (code === "Server" ? "ServerError" : code.replace("Dpop", "DPoP")));
for (const [name, fixture] of Object.entries({
  AuthorizationCodeService: "AuthorizationCodeFixture<TClient, TUser>",
  ClientService: "ClientFixture<TClient, TUser>",
  DeviceAuthorizationService: "DeviceFixture<TClient, TUser>",
  DiscoveryCache: "DiscoveryCacheContracts",
  IdentityUserStore: "IIdentityUserFixture<TUser>",
  ListableSessionService: "IIdentitySessionFixture",
  RevocableSessionService: "IIdentitySessionFixture",
  TokenGenerator: "IssuanceFixture<TService, TClient, TUser>",
  TokenPolicy: "IssuanceFixture<TService, TClient, TUser>",
  TokenReader: "TokenReaderFixture<TClient, TUser>",
  UserService: "UserFixture<TUser>",
})) mapped.set(name + "ContractOptions", "Testing.Contracts." + fixture);
for (const name of ["CodeExchangeBarriers", "DeviceCodeExchangeBarriers", "TokenRotationBarriers"])
  mapped.set(name, "Testing.Contracts.ClaimBarrier");
for (const name of ["AuthorizationCodeGrantServices", "ClientCredentialsGrantServices", "AuthorizationServerContext"])
  mapped.set(name, "AuthorizationServices<TClient, TUser>");
for (const name of ["AuthorizationCodeGrant", "ClientCredentialsGrant"])
  mapped.set(name + "Options", name);
mapped.set("DeviceAuthorizationOptions", "DeviceAuthorizationGrant");
mapped.set("AuthorizationServerConstructor", "AuthorizationServerOptions<TClient, TUser>");
mapped.set("ResourceServerConstructor", "ResourceServerOptions");
mapped.set("SecretInput", "Secret");
mapped.set("OAuth2ErrorClass", "OAuth2Exception");
mapped.set("isLocalOAuth2Error", "OAuth2Exception");
mapped.set("isUpstreamOAuth2Error", "UpstreamOAuth2Exception");
mapped.set("isExternalAuthError", "Identity.ExternalAuthException");
mapped.set("isIdentityError", "Identity.IdentityException");
mapped.set("BackchannelLogoutSubject", "LogoutCriteria");
members.set("parseScope", "Grants.ParseScope");
members.set("isSecretPlaceholder", "Secret.Placeholder");
for (const framework of ["Hono", "Express"]) {
  mapped.set(framework + "AuthorizationServer", "AspNetCore.AuthorizationRouting");
  mapped.set(framework + "AuthorizationServerConstructor", "AuthorizationServerOptions<TClient, TUser>");
  mapped.set(framework + "ResourceServer", "AspNetCore.ResourceAuthentication");
  mapped.set(framework + "ResourceServerConstructor", "ResourceServerOptions");
  mapped.set(framework + "AuthorizeHandlerOptions", "AuthorizationServices<TClient, TUser>");
  members.set(framework + "AuthenticateUserFn", "AuthorizationServices<TClient, TUser>.AuthenticateUserAsync");
  members.set(framework + "HandleConsentFn", "AuthorizationServices<TClient, TUser>.HandleConsentAsync");
  members.set(framework + "RoutesOptions", "AspNetCore.AuthorizationRouting.MapUdiboOAuth2AuthorizationServer");
}
members.set("HonoIdentityPaths", "Identity.IdentityRoutes<TUser>.Paths");
mapped.set("EncryptedCookieSessionStoreOptions", "EncryptedCookieSessionStore");
mapped.set("EncryptedCookieAuthRequestStorageOptions", "EncryptedCookieAuthRequestStorage");
mapped.set("MemorySessionStoreOptions", "MemorySessionStore");
mapped.set("supportsBackchannelLogout", "IBackchannelLogoutStore");
members.set("sessionStoreMaxAgeMs", "IBoundedSessionStore.MaxAge");
members.set("DEFAULT_PROXY_FORWARD_HEADERS", "BffProxyOptions.ForwardHeaders");
members.set("DEFAULT_SESSION_MAX_AGE_MS", "BffOptions.SessionMaxAge");
members.set("authorizationFromClaims", "Authorization.Authorization");
members.set("AuthorizationInit", "Authorization.FromValues");
mapped.set("AuthorizationFailure", "AuthorizationFailure");
mapped.set("OrganizationContext", "Authorization");
mapped.set("OrganizationMatch", "RequireConditions");
mapped.set("OrganizationRequirement", "RequireConditions");
mapped.set("ResourceServerServices", "ResourceServices<TClient, TUser>");
mapped.set("ResourceServerContext", "AuthenticatedContext<TClient, TUser>");
// Options that .NET passes as named method arguments map to the method that
// owns them. Validate these methods against the analyzer baseline as well.
for (const [name, target] of Object.entries({
  AccountLockoutOptions: "DefaultAccountLockout",
  EmailOtpServiceOptions: "EmailOtpService",
  ExternalAuthFlowOptions: "ExternalAuthFlow",
  IdentityErrorOptions: "IdentityException",
  MemoryLockoutStoreOptions: "MemoryLockoutStore",
  MfaVerifyFailureReason: "MfaVerification",
  PasswordIdentityServiceOptions: "PasswordIdentityService",
  RateLimiterOptions: "DefaultRateLimiter",
  TokenFlowServiceOptions: "TokenFlowService",
})) mapped.set(name, "Identity." + target);
for (const [name, target] of Object.entries({
  CodeDeliveryHook: "IdentityServiceOptions<TUser>.SendCodeAsync",
  ConsumeSignInLinkOptions: "IdentityService<TUser>.ConsumeSignInLinkAsync",
  DEFAULT_PBKDF2_ITERATIONS: "PasswordIdentityService.PasswordIdentityService",
  DeliveryHook: "IdentityMail.SendAsync",
  ExternalAuthFinishInput: "ExternalAuthFlow.FinishAsync",
  ExternalAuthStartInput: "ExternalAuthFlow.StartAsync",
  ExternalAuthorizationUrlInput: "IExternalProvider.BuildAuthorizationUrlAsync",
  ExternalProfileInput: "IExternalProvider.FetchProfileAsync",
  GenerateRecoveryCodesOptions: "RecoveryCodes.Generate",
  GenerateTotpCodeOptions: "Totp.GenerateCode",
  GeneratedTotpSecret: "Totp.GenerateSecret",
  IdentityErrorStatus: "IdentityException.Status",
  IdentityEventHook: "IdentityServiceOptions<TUser>.OnEventAsync",
  IdentityRateLimiters: "IdentityServiceOptions<TUser>.MailLimiters",
  OtpauthUriOptions: "Totp.BuildEnrollmentUri",
  RecoveryCodeVerification: "RecoveryCodes.Verify",
  RequestOtpOptions: "EmailOtpService.RequestAsync",
  SignInCodeFailureReason: "IdentityEvent.Reason",
  SignInFailureReason: "IdentityEvent.Reason",
  StartEnrollmentOptions: "MfaService.StartEnrollmentAsync",
  TotpVerification: "Totp.Verify",
  VerifyCaptchaOptions: "Captcha.VerifyAsync",
  VerifyEmailInput: "IdentityService<TUser>.VerifyEmailAsync",
  VerifyOtpOptions: "EmailOtpService.VerifyAsync",
  VerifyRecoveryCodeOptions: "RecoveryCodes.Verify",
  VerifySignInCodeResult: "IdentityService<TUser>.VerifySignInCodeAsync",
  VerifyTotpCodeOptions: "Totp.Verify",
})) members.set(name, "Identity." + target);
const platform = new Map([
  ["microsoftProvider", "Planned in [#1630](https://github.com/udibo/oauth2/issues/1630)"],
  ["MicrosoftProviderOptions", "Planned in [#1630](https://github.com/udibo/oauth2/issues/1630)"],
  ["isOAuth2Error", "Pattern match OAuth2Exception or UpstreamOAuth2Exception. Only the former may cross the local boundary."],
  ["ExpressMiddleware", "Microsoft.AspNetCore.Http.RequestDelegate"],
  ["ExpressNextFunction", "ASP.NET Core supplies the next RequestDelegate."],
  ["ExpressRequestLike", "Microsoft.AspNetCore.Http.HttpRequest"],
  ["ExpressResponseLike", "Microsoft.AspNetCore.Http.HttpResponse"],
  ["HonoResourceServerVariables", "ASP.NET Core sets HttpContext.User to the authenticated ClaimsPrincipal."],
  ["OAUTH2_CONTEXT_KEY", "ASP.NET Core uses HttpContext.User without a string key."],
  ["Clock", "System.TimeProvider"],
  ["systemClock", "System.TimeProvider.System"],
  ["epochSeconds", "System.DateTimeOffset.ToUnixTimeSeconds()"],
  ["base64urlEncode", "System.Buffers.Text.Base64Url.EncodeToString()"],
  ["base64urlDecode", "System.Buffers.Text.Base64Url.DecodeFromChars()"],
  ["toArrayBuffer", "JavaScript buffer conversion. .NET uses byte arrays and spans directly."],
  ["OAuth2Types", "TypeScript type registry. .NET uses generic type parameters on services."],
  ["IndexedDBRefreshTokenStorage", "IndexedDB is a browser API. Use IRefreshTokenStorage on the server."],
  ["IndexedDBRefreshTokenStorageOptions", "Configuration for browser-only IndexedDB."],
  ["SessionStorageAuthRequestStorage", "Browser sessionStorage belongs to the JavaScript client."],
  ["SessionStorageAuthRequestStorageOptions", "Configuration for browser-only sessionStorage."],
]);
for (const name of platform.keys())
  if (!symbols.some(symbol => symbol.name === name)) throw Error("Stale platform mapping for " + name);
members.set("DEFAULT_MAX_RETURN_TO_LENGTH", "RedirectUris.DefaultMaxReturnToLength");
for (const name of ["safeReturnTo", "SafeReturnToOptions"]) members.set(name, "RedirectUris.SafeReturnTo");
for (const name of ["loginContinuation", "LoginContinuationOptions"]) members.set(name, "RedirectUris.LoginContinuation");
for (const [name, member] of Object.entries({
  CODE_VERIFIER_MIN_LENGTH: "Pkce.MinVerifierLength",
  CODE_VERIFIER_MAX_LENGTH: "Pkce.MaxVerifierLength",
  CODE_VERIFIER_PATTERN: "Pkce.IsValidVerifier",
  validateCodeChallenge: "Pkce.IsValidChallenge",
  generateState: "Pkce.GenerateState",
  isGrantType: "GrantType.TryParse",
  parseBasicAuth: "BasicAuth.Parse",
  publicSuffixListInfo: "PublicSuffixList.Source",
  IsPublicSuffix: "PublicSuffixList.IsPublicSuffix",
  ChallengeMethod: "AuthorizationCodeGrant.ChallengeMethods",
  ChallengeMethods: "AuthorizationCodeGrant.ChallengeMethods",
  challengeMethods: "AuthorizationCodeGrant.ChallengeMethods",
  getChallengeMethod: "AuthorizationCodeGrant.ChallengeMethods",
})) members.set(name, member);
for (const [name, type] of Object.entries({
  AuthRequestStorageFactory: "IAuthRequestStorage",
  AuthenticationOutcome: "LoginResult<TUser>",
  BaseLoginOptions: "LoginOptions",
  BaseOptions: "DirectClientOptions",
  CombinedTokenReaderOptions: "CombinedTokenReader<TClient, TUser>",
  ContractTokenStore: "ITokenStore<TClient, TUser>",
  EndpointKey: "ServerEndpoint",
  ErrorResponse: "OAuth2Exception",
  ExchangeResult: "AuthorizationCallbackResult",
  GrantServiceRequirements: "AuthorizationServices<TClient, TUser>",
  GrantSettings: "GrantSettings",
  GenerateTokenRequest: "AccessTokenRequest<TClient, TUser>",
  grantSettings: "GrantSettings",
  bindingExtensions: "AccessTokenExtensions",
  JwtAccessTokenClient: "IClient",
  LoginRedirect: "AuthorizationRedirect",
  MemoryAuthRequestStorageFactory: "MemoryAuthRequestStorage",
  MemoryAuthorizationCodeServiceOptions: "Testing.MemoryAuthorizationCodeService<TClient, TUser>",
  MemoryClientServiceOptions: "Testing.MemoryClientService<TClient, TUser>",
  MemoryDeviceAuthorizationServiceOptions: "Testing.MemoryDeviceAuthorizationService<TClient, TUser>",
  MemoryUserServiceOptions: "Testing.MemoryUserService<TUser>",
  MemoryUserShape: "IUser",
  OAuth2ProblemDetailsExtensions: "OAuth2ErrorOptions",
  ResolvedEndpoints: "AuthorizationServerEndpoints",
  ResourcePolicyContext: "ResourcePolicy<TClient, TUser>",
  RotationTokenStore: "IRefreshTokenStore<TClient, TUser>",
  TokenRequest: "GrantRequest<TClient, TUser>",
  TokenRequestBinding: "TokenConfirmation",
  TokenResponse: "TokenResponse",
})) mapped.set(name, type);
for (const [name, member] of Object.entries({
  CodeReuseEvent: "AuthorizationServices<TClient, TUser>.OnCodeReuseAsync",
  DEFAULT_APPLE_CLIENT_SECRET_TTL_SECONDS: "Identity.AppleClientSecretOptions.LifetimeSeconds",
  DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES: "MemoryDiscoveryCache.MemoryDiscoveryCache",
  DEFAULT_DISCOVERY_TTL_MS: "MemoryDiscoveryCache.MemoryDiscoveryCache",
  DEFAULT_MAX_ACCESS_TOKEN_BYTES: "AuthorizationServerOptions<TClient, TUser>.MaxAccessTokenBytes",
  DEFAULT_MAX_ID_TOKEN_BYTES: "AuthorizationServerOptions<TClient, TUser>.MaxIdTokenBytes",
  DEFAULT_MAX_TRANSIENT_AGE_MS: "Identity.ExternalAuthFlow.ExternalAuthFlow",
  ExchangeOptions: "DirectClient.ExchangeAuthorizationCodeAsync",
  GenerateAuthorizationCodeOptions: "IAuthorizationCodeService<TClient, TUser>.GenerateCodeAsync",
  GenerateSigningKeyOptions: "SigningKey.Generate",
  IntrospectionResponse: "AuthorizationServer<TClient, TUser>.HandleIntrospectionRequestAsync",
  LogoutOptions: "DirectClient.LogoutAsync",
  LogoutRedirect: "DirectClient.LogoutAsync",
  Pbkdf2VerifierOptions: "Identity.LegacyPasswordVerifier.Pbkdf2",
  PollDeviceTokenOptions: "DirectClient.PollDeviceTokenAsync",
  RefreshExchangeOptions: "DirectClient.ExchangeRefreshTokenAsync",
  VerifyJwtOptions: "JwsKey.Verify",
  sealJson: "SealKey.Seal",
  unsealJson: "SealKey.Unseal",
  timingSafeEqualString: "Secret.Matches",
})) members.set(name, member);
for (const [name, type] of Object.entries({
  CodeExchange: "CodeExchangeOutcome<TClient, TUser>",
  AuthorizeParameters: "AuthorizeParameters",
  SIGNING_ALGORITHMS: "SigningAlgorithm",
  BUILT_IN_GRANT_TYPES: "GrantType",
  BffEndpoints: "BffPaths",
  OAuth2Client: "DirectClient",
})) mapped.set(name, type);
members.set("IntrospectionResult", "DirectClient.IntrospectAsync");
members.set("UserInfoClaims", "DirectClient.GetUserInfoAsync");
mapped.set("ClientTokenSizes", "ClientTokenSizes");
mapped.set("CheckClientTokenSizesOptions", "ClientTokenSizeOptions");
mapped.set("TokenSize", "TokenSize");
members.set("checkClientTokenSizes", "ClientTokenSizes.Check");
members.set("AuthorizedRequest", "DirectClient.SendAsync");
members.set("RECOVERY_CODE_LENGTH", "Identity.RecoveryCodes.Length");
members.set("BEARER_TOKEN", "TokenScheme.Bearer");
members.set("DPOP_TOKEN", "TokenScheme.DPoP");
members.set("SIGNED_OUT", "BffSessionState.IsAuthenticated");
for (const name of ["ServedBy", "UncheckedServices"])
  platform.set(name, "C# checks the client and user types of each grant against AuthorizationServices at compile time.");
for (const name of ["BffClient", "BffClientOptions"])
  platform.set(name, "Browser-side BFF client for JavaScript applications.");
platform.set("PrivateNetworkRefusedError", "PublicNetwork refuses the connection with System.Net.Http.HttpRequestException.");
for (const [name, member] of Object.entries({
  randomToken: "Secret.RandomToken",
  sha256Hash: "Secret.Sha256Hash",
  DPOP_SIGNING_ALGORITHMS: "DpopKey.Algorithm",
  PBKDF2_SHA256: "Identity.PasswordIdentityService.Algorithm",
  LEGACY_PBKDF2_ITERATIONS: "Identity.PasswordIdentityService.LegacyIterations",
  SIGN_IN_LINK_BINDING_PARAM: "Identity.SignInLinkBinding.Parameter",
  APPLE_AUDIENCE: "Identity.AppleClientSecretOptions.Audience",
  APPLE_CLIENT_SECRET_MAX_TTL_SECONDS: "Identity.AppleClientSecretOptions.MaxLifetimeSeconds",
})) members.set(name, member);
members.set("acceptScope", "Grants.AcceptScopeAsync");
members.set("capAtFamilyExpiry", "Grants.CapAtFamilyExpiry");
members.set("generateToken", "Grants.GenerateTokenAsync");
members.set("saveIssuedToken", "Grants.SaveIssuedTokenAsync");
members.set("grantServiceRequirements", "ExtensionGrant<TClient, TUser>.ValidateServices");
for (const name of ["AuthorizationCodeServiceDefaults", "AuthorizationCodeServiceDefaultsOptions", "authorizationCodeServiceDefaults"])
  mapped.set(name, "AuthorizationCodeDefaults");
mapped.set("IdentifierLookups", "Identity.IdentifierResolver<TUser>");
members.set("createIdentifierResolver", "Identity.IdentifierResolver<TUser>.ResolveAsync");
members.set("CreateTokenOptions", "Identity.TokenFlowService.CreateAsync");
members.set("ReplaceCredentialBinding", "Identity.ILegacyCredentialStore.UpgradeCredentialAsync");
members.set("JwtAccessTokenClaims", "AccessTokenMapping<TClient, TUser>.GetClientAsync");
mapped.set("OAuth2ClientEvent", "ClientEventArgs");
mapped.set("AuthenticatedEvent", "ClientEventArgs.Authenticated");
mapped.set("TokenRefreshedEvent", "ClientEventArgs.TokenRefreshed");
mapped.set("LoggedOutEvent", "ClientEventArgs.LoggedOut");
mapped.set("ErrorEvent", "ClientEventArgs.Failed");
platform.set("OAuth2ClientEventListener", "System.EventHandler<ClientEventArgs> subscribed to DirectClient.SessionChanged");
members.set("requestLogger", "AspNetCore.RequestLogging.UseUdiboOAuth2RequestLogging");
members.set("redactedRequestTarget", "AspNetCore.RequestLogging.RedactedRequestTarget");
members.set("VerifyIssuerOptions", "DirectClientOptions.AuthorizationOrigin");
members.set("FakeTenantTokenRequest", "Testing.FakeTenant.IssueAccessTokenAsync");
members.set("HonoBffResourceServer", "Bff.ProtectAsync");
const api = readdirSync("src").filter(name => name.startsWith("Udibo.")).flatMap(pkg =>
  ["Shipped", "Unshipped"].flatMap(state =>
    readFileSync("src/" + pkg + "/PublicAPI." + state + ".txt", "utf8").split(/\r?\n/)));
for (const [name, target] of mapped) {
  if (!symbols.some(s => s.name === name) || !api.includes("Udibo.OAuth2." + target))
    throw Error("Stale export mapping for " + name);
}
for (const [name, target] of members) {
  if (!symbols.some(s => s.name === name) || !api.some(s => s.startsWith("Udibo.OAuth2." + target + " =") || s.startsWith("const Udibo.OAuth2." + target + " =") || s.includes("Udibo.OAuth2." + target + "(") || s.includes("Udibo.OAuth2." + target + "<") || s.includes("Udibo.OAuth2." + target + ".get -> ")))
    throw Error("Stale member mapping for " + name);
}
if (!readFileSync("adapters/tenant/TenantContract.cs", "utf8").includes("Task RunAsync(ITenantContractFixture")) throw Error("Missing source adapter for runTenantContractTests");
// The documentation site drops raw HTML, so a generic name such as
// Token<TClient, TUser> must be a code span or its type parameters vanish.
function codeSpans(text: string): string {
  let out = "";
  let i = 0;
  for (const match of text.matchAll(/[\w.]+</g)) {
    if (match.index < i) continue;
    let end = match.index;
    while (end < text.length && /[\w.<]/.test(text[end])) {
      if (text[end] !== "<") { end++; continue; }
      let depth = 0;
      for (; end < text.length; end++) {
        if (text[end] === "<") depth++;
        else if (text[end] === ">" && --depth === 0) break;
      }
      if (depth !== 0) break;
      end++;
    }
    if (!text.slice(match.index, end).includes(">")) continue;
    out += text.slice(i, match.index) + "`" + text.slice(match.index, end) + "`";
    i = end;
  }
  return out + text.slice(i);
}
const lines = ["# TypeScript to C# export map", "",
  "Regenerate with `node scripts/export-map.ts` in csharp/. CI validates the mapped C# names against the public API and refuses unaccounted exports.", "",
  "| Import | TypeScript | C# |", "| --- | --- | --- |"];
for (const {specifier, name} of symbols) {
  const key = name.replace(/^ExpressBff/, "HonoBff");
  const target = mapped.get(key) ?? members.get(key) ?? platform.get(key) ?? (name === "runTenantContractTests" ? "TenantContract.RunAsync (source adapter in tools/tenant)" : name === "ScopeSyntaxError" ? "System.FormatException" :
    specifier.includes("/react") ? "React UI stays in TypeScript" : undefined);
  if (!target) throw Error("Unmapped TypeScript export " + specifier + " " + name);
  lines.push("| `" + specifier + "` | `" + name + "` | " + codeSpans(target) + " |");
}
// The formatted TypeScript classes keep declarations at two spaces and their
// closing brace at column zero. Refuse unfamiliar forms so new APIs need review.
function checkClass(file: string, type: string, target: string, aliases: Record<string, string> = {}) {
  const source = readFileSync("../typescript/src/" + file, "utf8");
  const declaration = new RegExp("^(?:export )?class " + type + "\\b(?:<[^{}]*>)?[^\\n]*\\{\\r?\\n([\\s\\S]*?)^\\}", "m");
  const body = declaration.exec(source)?.[1];
  if (!body) throw Error("Cannot find class " + type);
  const found = new Map<string, string>();
  for (const line of body.split(/\r?\n/)) {
    if (!/^  [A-Za-z_$]/.test(line) || /^  (?:protected |private |constructor\(|(?:readonly |async |get |set )*#)/.test(line)) continue;
    const match = /^  (?:public )?(?:readonly )?(?:(async|get|set) )?([\w$]+)\??(\(|:)/.exec(line);
    if (!match) throw Error("Unrecognized " + type + " declaration: " + line);
    const [, kind, name, delimiter] = match;
    const property = kind === "get" || kind === "set" || delimiter === ":";
    if (type === "AuthorizationServerClass" && name === "grants") {
      const slots = ["AuthorizationCode", "ClientCredentials", "RefreshToken", "DeviceCode", "Password", "TokenExchange", "ExtraGrants"];
      const options = "AuthorizationServerOptions<TClient, TUser>";
      for (const slot of slots) {
        if (!api.some(symbol => symbol.startsWith("Udibo.OAuth2." + options + "." + slot + ".get -> ")))
          throw Error("Missing C# grant slot " + slot);
      }
      found.set(name, options + ".{" + slots.join(", ") + "}");
      continue;
    }
    if (type === "ResourceServerClass" && name === "throwOnError") {
      found.set(name, target + ".AuthenticateAsync");
      continue;
    }
    const method = Object.hasOwn(aliases, name) ? aliases[name] :
      name[0].toUpperCase() + name.slice(1) + (property ? "" : "Async");
    const qualified = method.includes(".") ? method : target + "." + method;
    const prefix = "Udibo.OAuth2." + qualified;
    const endings = property && !method.endsWith("Async") ? [".get -> "] : name === "subscribe" ? [" -> "] : ["(", "<"];
    if (!api.some(symbol => endings.some(end => symbol.replace(/^static /, "").startsWith(prefix + end))))
      throw Error("Missing C# equivalent of " + type + "." + name);
    found.set(name, qualified);
  }
  if (!found.size) throw Error("No members for " + type);
  for (const name of Object.keys(aliases)) {
    if (!found.has(name)) throw Error("Stale member mapping for " + type + "." + name);
  }
  lines.push("", "## " + type.replace(/Class$/, "") + " members", "", "| TypeScript | C# |", "| --- | --- |");
  for (const [name, method] of found) lines.push("| `" + name + "` | `" + method + "` |");
}
checkClass("server/authorization-server.ts", "AuthorizationServerClass", "AuthorizationServer<TClient, TUser>", {
  resourceServer: "ResourceServer<TClient, TUser>.AuthenticateAsync",
  throwOnError: "ResourceServer<TClient, TUser>.AuthenticateAsync",
  scopesSupported: "AuthorizationServerOptions<TClient, TUser>.ScopesSupported",
  claimsSupported: "AuthorizationServerOptions<TClient, TUser>.ClaimsSupported",
  signingKeys: "AuthorizationServices<TClient, TUser>.SigningKeys",
  oidcEnabled: "AuthorizationServices<TClient, TUser>.OidcEnabled",
  authorizationContext: "ResolveServicesAsync",
  resolveEndpoints: "AuthorizationServices<TClient, TUser>.ResolveEndpoints",
  bearerToken: "BearerToken", authorizeRequestAsGet: "ConvertAuthorizeFormAsync",
  parseAuthorizeParameters: "AuthorizeParameters.Parse", authenticateClient: "ClientCredentials.AuthenticateAsync",
  getMetadata: "Metadata",
});
checkClass("client/direct-client.ts", "DirectClient", "DirectClient", {
  subscribe: "SessionChanged", fetch: "SendAsync", decodeIdToken: "DecodeUnverifiedIdToken",
});
checkClass("identity/service.ts", "IdentityService", "Identity.IdentityService<TUser>");
checkClass("identity/mfa/service.ts", "MfaService", "Identity.MfaService");
checkClass("identity/passkeys/service.ts", "PasskeyService", "Identity.PasskeyService", {
  listPasskeys: "ListAsync", renamePasskey: "RenameAsync", removePasskey: "RemoveAsync",
});
checkClass("adapters/hono/bff/bff.ts", "HonoBff", "Bff", {
  routes: "HandleAsync", loginHandler: "HandleAsync", callbackHandler: "HandleAsync",
  logoutHandler: "HandleAsync", sessionHandler: "HandleAsync", backchannelHandler: "HandleAsync",
  loginContinuation: "LoginContinuation", attachToken: "ProtectAsync", requireScope: "ProtectAsync",
  protect: "ProtectAsync", proxy: "HandleAsync",
});
checkClass("server/resource-server.ts", "ResourceServerClass", "ResourceServer<TClient, TUser>", {
  clockSkewSeconds: "ClockSkew", errorFormat: "UseProblemDetails", authenticate: "AuthenticateAsync",
  buildWwwAuthenticate: "BuildWwwAuthenticate", createErrorResponse: "CreateErrorResponse",
  handleError: "CreateErrorResponse", handleAuthError: "CreateErrorResponse", assertAuthorized: "AssertAuthorized",
  scopeSatisfies: "ScopeSatisfies", hasScope: "HasScope", assertScope: "AssertScope",
});
lines.push("", "The C# server validates settings at construction. AuthenticateAsync throws on failure.",
  "Call CreateErrorResponse at the HTTP boundary to translate the exception and attach the challenge.");
const output = lines.join("\n") + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync("EXPORTS.md", "utf8") !== output) throw Error("Regenerate EXPORTS.md");
} else writeFileSync("EXPORTS.md", output);
