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
const api = readdirSync("src").filter(name => name.startsWith("Udibo.")).flatMap(pkg =>
  ["Shipped", "Unshipped"].flatMap(state =>
    readFileSync("src/" + pkg + "/PublicAPI." + state + ".txt", "utf8").split(/\r?\n/)));
for (const [name, target] of mapped) {
  if (!symbols.some(s => s.name === name) || !api.includes("Udibo.OAuth2." + target))
    throw Error("Stale export mapping for " + name);
}
for (const [name, target] of members) {
  if (!symbols.some(s => s.name === name) || !api.some(s => s.includes("Udibo.OAuth2." + target + (target.endsWith("Placeholder") ? " =" : "(")) || s.includes("Udibo.OAuth2." + target + "<") || s.includes("Udibo.OAuth2." + target + ".get -> ")))
    throw Error("Stale member mapping for " + name);
}
const lines = ["# TypeScript to C# export map", "",
  "Regenerate with `node scripts/export-map.ts` in csharp/. Pending exports are tracked in [#691](https://github.com/udibo/oauth2/issues/691).", "",
  "| Import | TypeScript | C# |", "| --- | --- | --- |"];
for (const {specifier, name} of symbols) {
  const target = mapped.get(name) ?? members.get(name) ?? (name === "ScopeSyntaxError" ? "System.FormatException" :
    specifier.includes("/react") ? "React UI stays in TypeScript" : "Pending");
  lines.push("| `" + specifier + "` | `" + name + "` | " + target + " |");
}
const output = lines.join("\n") + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync("EXPORTS.md", "utf8") !== output) throw Error("Regenerate EXPORTS.md");
} else writeFileSync("EXPORTS.md", output);
