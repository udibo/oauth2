import {execFileSync} from "node:child_process";
import {readFileSync, writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {publicSymbols} from "../../typescript/scripts/_exports.ts";

const symbols = publicSymbols(resolve("../typescript/"));
const php = new Set<string>(JSON.parse(execFileSync("php", ["scripts/api.php"], {encoding: "utf8"})));
const mapping = new Map(Object.entries({
  SigningKey: "Crypto\\SigningKey", importSigningKeyJwk: "Crypto\\SigningKey::__construct",
  signJwt: "Crypto\\SigningKey::sign", verifyJwt: "Crypto\\VerificationKey::verify",
  hashPassword: "Crypto\\Password::hash", verifyPassword: "Crypto\\Password::verify",
  parsePhc: "Crypto\\Password::parsePhc", decodeTotpSecret: "Crypto\\Totp::decode",
  generateTotpCode: "Crypto\\Totp::code", verifyTotpCode: "Crypto\\Totp::verify",
  hashRecoveryCode: "Crypto\\RecoveryCode::hash", normalizeRecoveryCode: "Crypto\\RecoveryCode::normalize",
  verifyRecoveryCode: "Crypto\\RecoveryCode::verify",
  DpopReplayStore: "Store\\DpopReplayStoreInterface", MemoryDpopReplayStore: "Store\\MemoryDpopReplayStore",
  RateLimitStore: "Store\\RateLimitStoreInterface", MemoryRateLimitStore: "Store\\MemoryRateLimitStore",
  runDpopReplayStoreContractTests: "Testing\\Contract\\DpopReplayStoreContract",
  runRateLimitStoreContractTests: "Testing\\Contract\\RateLimitStoreContract",
  IdentityUser: "Identity\\IdentityUserInterface", IdentityUserStore: "Store\\IdentityUserStoreInterface",
  PasswordCredential: "Identity\\PasswordCredential", PasswordHashParams: "Identity\\PasswordHashParams",
  IdentityError: "Identity\\IdentityError", IdentityErrorCode: "Identity\\IdentityErrorCode",
  IdentityErrorOptions: "Identity\\IdentityError::__construct", identityErrorStatus: "Identity\\IdentityErrorCode::status",
  ReplaceCredentialBinding: "Store\\IdentityUserStoreInterface::replaceCredential",
  runIdentityUserStoreContractTests: "Testing\\Contract\\IdentityUserStoreContract",
  SessionSummary: "Identity\\SessionSummary", RevocableSessionService: "Identity\\RevocableSessionServiceInterface",
  ListableSessionService: "Identity\\ListableSessionServiceInterface",
  runRevocableSessionServiceContractTests: "Testing\\Contract\\RevocableSessionServiceContract",
  runListableSessionServiceContractTests: "Testing\\Contract\\ListableSessionServiceContract",
  Passkey: "Store\\Passkey", PasskeyUse: "Store\\PasskeyUse", PasskeyAddResult: "Store\\PasskeyAddResult",
  PasskeyStore: "Store\\PasskeyStoreInterface", MemoryPasskeyStore: "Store\\MemoryPasskeyStore",
  runPasskeyStoreContractTests: "Testing\\Contract\\PasskeyStoreContract",
  PasskeyChallenge: "Store\\PasskeyChallenge", PasskeyChallengeStore: "Store\\PasskeyChallengeStoreInterface",
  MemoryPasskeyChallengeStore: "Store\\MemoryPasskeyChallengeStore",
  runPasskeyChallengeStoreContractTests: "Testing\\Contract\\PasskeyChallengeStoreContract",
  Client: "ClientInterface", User: "UserInterface", AccessTokenFormat: "AccessTokenFormat",
  AccessTokenRequest: "AccessTokenRequest", RefreshTokenRequest: "RefreshTokenRequest",
  AccessTokenExtensions: "AccessTokenExtensions", ActorClaim: "ActorClaim",
  AuthenticationContext: "AuthenticationContext", TokenConfirmation: "TokenConfirmation",
  ScopeDecision: "ScopeDecision", SigningAlgorithm: "SigningAlgorithm",
  Token: "Token", RefreshToken: "RefreshToken", TokenTypeHint: "TokenTypeHint",
  TokenReader: "Store\\TokenReaderInterface", TokenStore: "Store\\TokenStoreInterface",
  RefreshTokenStore: "Store\\RefreshTokenStoreInterface", MemoryTokenStore: "Store\\MemoryTokenStore",
  MemoryTokenStoreOptions: "Store\\MemoryTokenStore::__construct",
  runTokenStoreContractTests: "Testing\\Contract\\TokenStoreContract",
  runTokenExchangeContractTests: "Testing\\Contract\\TokenStoreContract",
  runDpopTokenStorageContractTests: "Testing\\Contract\\TokenStoreContract",
  runTokenReaderContractTests: "Testing\\Contract\\TokenReaderContract",
  CodeExchange: "Store\\Exchanged or Store\\Claimed or Store\\Refused",
  DeviceAuthorization: "DeviceAuthorization", DeviceAuthorizationKey: "DeviceAuthorizationKey",
  deviceAuthorizationKey: "DeviceAuthorization::key", DeviceAuthorizationService: "Store\\DeviceAuthorizationServiceInterface",
  DeviceCodeTokenStore: "Store\\DeviceCodeTokenStoreInterface",
  MemoryDeviceAuthorizationService: "Store\\ReferenceTokenStore::devices", MemoryDeviceAuthorizationServiceOptions: "Store\\ReferenceTokenStore::devices",
  runDeviceAuthorizationServiceContractTests: "Testing\\Contract\\DeviceAuthorizationServiceContract",
  runDeviceCodeExchangeContractTests: "Testing\\Contract\\DeviceCodeExchangeContract",
  MfaTotpRecord: "Store\\MfaTotpRecord", MfaStore: "Store\\MfaStoreInterface", MemoryMfaStore: "Store\\MemoryMfaStore",
  runMfaStoreContractTests: "Testing\\Contract\\MfaStoreContract",
  OtpRecord: "Store\\OtpRecord", OtpStore: "Store\\OtpStoreInterface", MemoryOtpStore: "Store\\MemoryOtpStore",
  runOtpStoreContractTests: "Testing\\Contract\\OtpStoreContract",
  LockoutRecord: "Store\\LockoutRecord", LockoutStore: "Store\\LockoutStoreInterface",
  MemoryLockoutStore: "Store\\MemoryLockoutStore", MemoryLockoutStoreOptions: "Store\\MemoryLockoutStore::__construct",
  AccountLockout: "Identity\\AccountLockoutInterface", DefaultAccountLockout: "Identity\\DefaultAccountLockout",
  AccountLockoutOptions: "Identity\\DefaultAccountLockout::__construct", LockoutStatus: "Identity\\LockoutStatus",
  LockoutFailureResult: "Identity\\LockoutFailureResult", runLockoutStoreContractTests: "Testing\\Contract\\LockoutStoreContract",
  AuthorizationCode: "AuthorizationCode", AuthorizationCodeService: "Store\\AuthorizationCodeServiceInterface",
  AuthorizationCodeTokenStore: "Store\\AuthorizationCodeTokenStoreInterface",
  MemoryAuthorizationCodeService: "Store\\ReferenceTokenStore::authorizationCodes",
  MemoryAuthorizationCodeServiceOptions: "Store\\ReferenceTokenStore::authorizationCodes",
  runAuthorizationCodeServiceContractTests: "Testing\\Contract\\AuthorizationCodeServiceContract",
  runCodeExchangeContractTests: "Testing\\Contract\\CodeExchangeContract",
  AuthRequestRecord: "AuthRequestRecord", AuthRequestStorage: "Store\\AuthRequestStorageInterface",
  MemoryAuthRequestStorage: "Store\\MemoryAuthRequestStorage", MemoryAuthRequestStorageOptions: "Store\\MemoryAuthRequestStorage::__construct",
  StoredAuthRequestRecord: "Store\\StoredAuthRequestRecord", storedAuthRequestRecord: "Store\\StoredAuthRequestRecord::fromRecord",
  restoreAuthRequestRecord: "Store\\StoredAuthRequestRecord::restore",
  runAuthRequestStorageContractTests: "Testing\\Contract\\AuthRequestStorageContract",
  TokenGenerator: "TokenGeneratorInterface", TokenPolicy: "TokenPolicyInterface",
  DefaultTokenPolicyOptions: "DefaultTokenPolicy::__construct",
  defaultTokenPolicy: "DefaultTokenPolicy", opaqueTokenGenerator: "OpaqueTokenGenerator",
  runTokenPolicyContractTests: "Testing\\Contract\\TokenPolicyContract",
  runTokenGeneratorContractTests: "Testing\\Contract\\TokenGeneratorContract",
  ClientService: "Store\\ClientServiceInterface", UserService: "Store\\UserServiceInterface",
  MemoryClientService: "Store\\MemoryClientService", MemoryUserService: "Store\\MemoryUserService",
  MemoryClientServiceOptions: "Store\\MemoryClientService::__construct",
  runClientServiceContractTests: "Testing\\Contract\\ClientServiceContract",
  runUserServiceContractTests: "Testing\\Contract\\UserServiceContract",
  Scope: "Scope", Secret: "Secret", SECRET_PLACEHOLDER: "Secret::PLACEHOLDER",
  ManualClock: "Testing\\ManualClock", BasicAuth: "BasicAuth",
  encodeBasicAuth: "BasicAuth::encode", tryParseBasicAuth: "BasicAuth::parse",
  generateCodeVerifier: "Pkce::generateVerifier", generateCodeChallenge: "Pkce::challenge",
  verifyCodeChallenge: "Pkce::verify", validateCodeVerifier: "Pkce::valid",
  OAuth2Error: "OAuth2Error", OAuth2ErrorOptions: "OAuth2Error::__construct",
  OAuth2ErrorCode: "ErrorCode", toOAuth2Error: "OAuth2Error::atBoundary",
  matchRedirectUri: "RedirectUri::match", classifyIdentifier: "Text::identifier",
  deriveSealKey: "SealKey::__construct", seal: "SealKey::seal", unseal: "SealKey::unseal",
}));
for (const [name, target] of mapping) {
  if (!symbols.some(s => s.name === name) || !target.split(" or ").every(name => php.has(name))) throw Error("Stale mapping " + name + " to " + target);
}
const out = ["# TypeScript to PHP export map", "",
  "Regenerate from php/ with `node scripts/export-map.ts`. Names are relative to Udibo\\OAuth2. Pending exports are tracked by [#664](https://github.com/udibo/oauth2/issues/664).",
  "", "| Import | TypeScript | PHP |", "| --- | --- | --- |"];
for (const {specifier, name} of symbols) {
  const target = mapping.get(name);
  out.push("| `" + specifier + "` | `" + name + "` | " + (target ? "`" + target + "`" : "Pending") + " |");
}
const result = out.join("\n") + "\n";
if (process.argv.includes("--check")) {
  if (result !== readFileSync("EXPORTS.md", "utf8")) throw Error("Stale EXPORTS.md");
} else writeFileSync("EXPORTS.md", result);
