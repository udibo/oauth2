import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols } from "../../typescript/scripts/_exports.ts";

const api = new Map([
  ["hashPassword", "Udibo::OAuth2::Identity::PasswordHasher"],
  ["verifyPassword", "Udibo::OAuth2::Identity::PasswordHasher"],
  ["PasswordCredential", "Udibo::OAuth2::Identity::PasswordCredential"],
  ["PasswordHasher", "Udibo::OAuth2::Identity::PasswordHasher"],
  ["LegacyPasswordVerifier", "Udibo::OAuth2::Identity::LegacyVerifier"],
  ["PasswordNotCheckedError", "Udibo::OAuth2::Identity::PasswordNotChecked"],
  ["parsePhc", "Udibo::OAuth2::Identity::LegacyVerifier.parse_phc"],
  ["pbkdf2Verifier", "Udibo::OAuth2::Identity::LegacyVerifier.new"],
  ["generateTotpSecret", "Udibo::OAuth2::Identity::Totp.generate"],
  ["decodeTotpSecret", "Udibo::OAuth2::Identity::Totp.decode"],
  ["generateTotpCode", "Udibo::OAuth2::Identity::Totp"],
  ["verifyTotpCode", "Udibo::OAuth2::Identity::Totp"],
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
  ["ManualClock", "Udibo::OAuth2::Testing::ManualClock"],
  ["validateCodeVerifier", "Udibo::OAuth2::Crypto.valid_verifier?"],
  ["toOAuth2Error", "Udibo::OAuth2::Error.at_boundary"],
  ["OAuth2Error", "Udibo::OAuth2::Error"],
  ["parseScope", "Udibo::OAuth2::Scope.parse"],
  ["encodeBasicAuth", "Udibo::OAuth2::Basic.encode"],
  ["parseBasicAuth", "Udibo::OAuth2::Basic.parse"],
  ["Secret", "Udibo::OAuth2::Secret"],
]);
const symbols = publicSymbols(fileURLToPath(new URL("../../typescript/", import.meta.url)));
const lines = [
  "# TypeScript to Ruby exports", "",
  "Regenerate with `node scripts/export-map.ts`. Pending exports are tracked in [#711](https://github.com/udibo/oauth2/issues/711).", "",
  "| Entry | TypeScript | Ruby |", "| --- | --- | --- |",
];
for (const name of api.keys()) {
  if (!symbols.some((s) => s.name === name)) throw Error("Unknown export " + name);
}
for (const { name, specifier } of symbols) {
  const target = api.get(name);
  const status = target ? "`" + target + "`" : specifier.includes("/react") ? "Browser only" : "Pending";
  lines.push("| `" + specifier + "` | `" + name + "` | " + status + " |");
}
const path = new URL("../EXPORTS.md", import.meta.url);
const result = lines.join("\n") + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync(path, "utf8") !== result) throw Error("Stale Ruby export map");
} else {
  writeFileSync(path, result);
}
