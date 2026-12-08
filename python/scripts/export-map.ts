// Build the Python export inventory from the public TypeScript declarations
// that the reference documentation and the Rust and Go export maps use.
//
// `implemented` maps a TypeScript export to its Python API. Write Python names
// in backticks, fully qualified (`udibo.oauth2.Scope`): tests/test_exports.py
// imports every backticked `udibo.` name in an Available row, so a renamed or
// removed Python name fails CI.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols, type PublicSymbol } from "../../typescript/scripts/_exports.ts";

const implemented: Record<string, string> = {
  AccessDeniedError: "`udibo.oauth2.AccessDeniedError`",
  AccountSelectionRequiredError: "`udibo.oauth2.AccountSelectionRequiredError`",
  AuthorizationPendingError: "`udibo.oauth2.AuthorizationPendingError`",
  BasicAuth: "`udibo.oauth2.BasicAuth`",
  CODE_VERIFIER_MAX_LENGTH: "`udibo.oauth2.pkce.CODE_VERIFIER_MAX_LENGTH`",
  CODE_VERIFIER_MIN_LENGTH: "`udibo.oauth2.pkce.CODE_VERIFIER_MIN_LENGTH`",
  CODE_VERIFIER_PATTERN: "`udibo.oauth2.pkce.CODE_VERIFIER_PATTERN`",
  ChallengeMethod: "`udibo.oauth2.pkce.ChallengeMethod`",
  ChallengeMethods: "a mapping of names to `udibo.oauth2.pkce.ChallengeMethod`",
  Clock: "`udibo.oauth2.Clock`",
  ConsentRequiredError: "`udibo.oauth2.ConsentRequiredError`",
  DEFAULT_MAX_RETURN_TO_LENGTH: "`udibo.oauth2.url.DEFAULT_MAX_RETURN_TO_LENGTH`",
  ErrorResponse: "the dict from `udibo.oauth2.OAuth2Error.to_oauth2_dict`",
  ExpiredTokenError: "`udibo.oauth2.ExpiredTokenError`",
  InsufficientPermissionsError: "`udibo.oauth2.InsufficientPermissionsError`",
  InsufficientScopeError: "`udibo.oauth2.InsufficientScopeError`",
  InteractionRequiredError: "`udibo.oauth2.InteractionRequiredError`",
  InvalidClientError: "`udibo.oauth2.InvalidClientError`",
  InvalidDpopProofError: "`udibo.oauth2.InvalidDpopProofError`",
  InvalidGrantError: "`udibo.oauth2.InvalidGrantError`",
  InvalidRequestError: "`udibo.oauth2.InvalidRequestError`",
  InvalidScopeError: "`udibo.oauth2.InvalidScopeError`",
  InvalidTargetError: "`udibo.oauth2.InvalidTargetError`",
  InvalidTokenError: "`udibo.oauth2.InvalidTokenError`",
  IsPublicSuffix: "`udibo.oauth2.server.IsPublicSuffix`",
  LoginContinuationOptions: "keyword arguments of `udibo.oauth2.url.login_continuation`",
  LoginRequiredError: "`udibo.oauth2.LoginRequiredError`",
  ManualClock: "`udibo.oauth2.testing.ManualClock`",
  OAuth2Error: "`udibo.oauth2.OAuth2Error`",
  OAuth2ErrorCode: "`udibo.oauth2.ErrorCode`",
  OAuth2ErrorOptions: "keyword arguments of `udibo.oauth2.OAuth2Error`",
  RedirectUriPatternRule: "`udibo.oauth2.server.RedirectUriPatternRule`",
  RedirectUriPatternViolation: "`udibo.oauth2.server.RedirectUriPatternViolation`",
  RequestNotSupportedError: "`udibo.oauth2.RequestNotSupportedError`",
  RequestUriNotSupportedError: "`udibo.oauth2.RequestUriNotSupportedError`",
  SECRET_PLACEHOLDER: "`udibo.oauth2.SECRET_PLACEHOLDER`",
  SafeReturnToOptions: "keyword arguments of `udibo.oauth2.url.safe_return_to`",
  Scope: "`udibo.oauth2.Scope`",
  ScopeSyntaxError: "`udibo.oauth2.ScopeSyntaxError`",
  Secret: "`udibo.oauth2.Secret`",
  ServerError: "`udibo.oauth2.ServerError`",
  SlowDownError: "`udibo.oauth2.SlowDownError`",
  TemporarilyUnavailableError: "`udibo.oauth2.TemporarilyUnavailableError`",
  UnauthorizedClientError: "`udibo.oauth2.UnauthorizedClientError`",
  UnsupportedGrantTypeError: "`udibo.oauth2.UnsupportedGrantTypeError`",
  UnsupportedResponseTypeError: "`udibo.oauth2.UnsupportedResponseTypeError`",
  UnsupportedTokenTypeError: "`udibo.oauth2.UnsupportedTokenTypeError`",
  UseDpopNonceError: "`udibo.oauth2.UseDpopNonceError`",
  base64urlDecode: "`udibo.oauth2.crypto.base64url_decode`",
  base64urlEncode: "`udibo.oauth2.crypto.base64url_encode`",
  challengeMethods: "`udibo.oauth2.pkce.CHALLENGE_METHODS`",
  checkRedirectUriPattern: "`udibo.oauth2.server.check_redirect_uri_pattern`",
  deriveSealKey: "`udibo.oauth2.crypto.derive_seal_key`",
  encodeBasicAuth: "`udibo.oauth2.encode_basic_auth`",
  epochSeconds: "`udibo.oauth2.clock.epoch_seconds`",
  generateCodeChallenge: "`udibo.oauth2.pkce.s256_challenge`",
  generateCodeVerifier: "`udibo.oauth2.pkce.generate_code_verifier`",
  generateState: "`udibo.oauth2.pkce.generate_state`",
  getChallengeMethod: "`udibo.oauth2.pkce.get_challenge_method`",
  isLocalOAuth2Error: "`udibo.oauth2.is_local_oauth2_error`",
  isOAuth2Error: "isinstance with `udibo.oauth2.OAuth2Error`",
  isPublicSuffix: "`udibo.oauth2.server.public_suffix.is_public_suffix`",
  isRedirectUriPattern: "`udibo.oauth2.server.is_redirect_uri_pattern`",
  isSecretPlaceholder: "`udibo.oauth2.is_secret_placeholder`",
  isUpstreamOAuth2Error: "`udibo.oauth2.is_upstream_error`",
  loginContinuation: "`udibo.oauth2.url.login_continuation`",
  matchRedirectUri: "`udibo.oauth2.server.match_redirect_uri`",
  parseBasicAuth: "`udibo.oauth2.parse_basic_auth`",
  publicSuffixListInfo: "`udibo.oauth2.server.public_suffix.PUBLIC_SUFFIX_LIST_INFO`",
  randomToken: "`udibo.oauth2.crypto.random_token`",
  safeReturnTo: "`udibo.oauth2.url.safe_return_to`",
  seal: "`udibo.oauth2.crypto.seal`",
  sealJson: "`udibo.oauth2.crypto.seal_json`",
  sha256Hash: "`udibo.oauth2.crypto.sha256_hash`",
  systemClock: "`udibo.oauth2.SYSTEM_CLOCK`",
  timingSafeEqualString: "`udibo.oauth2.crypto.timing_safe_equal_string`",
  toOAuth2Error: "`udibo.oauth2.to_oauth2_error`",
  tryParseBasicAuth: "`udibo.oauth2.try_parse_basic_auth`",
  unseal: "`udibo.oauth2.crypto.unseal`",
  unsealJson: "`udibo.oauth2.crypto.unseal_json`",
  validateCodeChallenge: "`udibo.oauth2.pkce.validate_code_challenge`",
  validateCodeVerifier: "`udibo.oauth2.pkce.validate_code_verifier`",
  verifyCodeChallenge: "`udibo.oauth2.pkce.verify_code_challenge`",
};

// Exports Python does not port, with the reason.
const notPorted: Record<string, string> = {
  OAuth2ErrorClass: "Python names an error class as type[OAuth2Error].",
  OAuth2ProblemDetailsExtensions: "OAuth2Error.to_dict returns a plain dict; the extension members are documented on OAuth2Error.",
  SecretInput: "A parameter that takes a secret accepts a str or a Secret; no alias is needed.",
  toArrayBuffer: "Python uses bytes throughout.",
};

function issue(n: number): string {
  return `[#${n}](https://github.com/udibo/oauth2/issues/${n})`;
}

function disposition({ name, file, specifier }: PublicSymbol): [string, string] {
  if (specifier.includes("/react")) return ["Browser UI", "TypeScript"];
  if (Object.hasOwn(implemented, name)) return [implemented[name]!, "Available"];
  if (Object.hasOwn(notPorted, name)) return [notPorted[name]!, "Not ported"];
  if (/^(IndexedDB|SessionStorage|LocalStorage|Browser)/.test(name) && file.startsWith("client/")) {
    return ["Browser API", "TypeScript"];
  }
  if (specifier.includes("/hono/bff")) return ["Planned", issue(705)];
  if (specifier.includes("/express/") || specifier.includes("/hono/")) return ["Planned: ASGI, FastAPI, Django and Flask adapters", issue(706)];
  if (specifier.includes("/testing/contract")) return ["Planned", issue(696)];
  if (specifier.includes("/identity/passkeys")) return ["Planned", issue(704)];
  if (/identity\/(external|providers)/.test(file)) return ["Planned", issue(704)];
  if (specifier.includes("/identity")) return ["Planned", issue(703)];
  if (specifier.includes("/client")) return ["Planned", issue(699)];
  if (specifier.includes("/server/resource") || /jwks-token-reader|introspection-token-reader|resource-server/.test(file)) {
    return ["Planned", issue(698)];
  }
  if (file.includes("/grants/")) return ["Planned", issue(701)];
  if (/oidc|signing|userinfo|id-token/i.test(file)) return ["Planned", issue(702)];
  if (file.startsWith("server/services/")) return ["Planned", issue(696)];
  if (file === "models/authorization.ts") return ["Planned", issue(698)];
  if (file.startsWith("models/")) return ["Planned", issue(696)];
  if (file.startsWith("server/")) return ["Planned", issue(700)];
  if (specifier.includes("/testing")) return ["Planned", issue(708)];
  if (/crypto|jwt|jws|jwk|seal|pbkdf2|totp/i.test(file)) return ["Planned", issue(695)];
  return ["Planned", issue(694)];
}

const root = fileURLToPath(new URL("../../typescript/", import.meta.url));
const symbols = publicSymbols(root);
const names = new Set(symbols.map((s) => s.name));
for (const name of [...Object.keys(implemented), ...Object.keys(notPorted)]) {
  if (!names.has(name)) throw new Error(`Python mapping refers to an unknown TypeScript export: ${name}`);
}
const rows = symbols.map((symbol) => ({ symbol, disposition: disposition(symbol) }));
const count = (status: string): number => rows.filter((row) => row.disposition[1] === status).length;
const lines = [
  "# TypeScript to Python export map", "",
  `This inventory covers ${symbols.length} public TypeScript exports, grouped by import path: ` +
    `${count("Available")} available in Python, ${count("Not ported")} not ported with a reason, ` +
    `${count("TypeScript")} browser-only, and the rest planned in the issue named. ` +
    "Python names are fully qualified; `from udibo import oauth2` is the usual import.", "",
  "Regenerate from the repository with `node python/scripts/export-map.ts`. CI checks this file against the " +
    "published TypeScript entrypoints, and `tests/test_exports.py` imports every Python name an Available row gives.", "",
];
for (const entry of new Set(symbols.map((s) => s.specifier))) {
  lines.push(`## \`${entry}\``, "", "| TypeScript export | Python API | Status |", "| --- | --- | --- |");
  for (const { symbol, disposition: [target, status] } of rows.filter((row) => row.symbol.specifier === entry)) {
    lines.push(`| \`${symbol.name}\` | ${target} | ${status} |`);
  }
  lines.push("");
}
const target = new URL("../EXPORTS.md", import.meta.url);
const output = lines.join("\n");
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== output) {
    process.stderr.write("Python export inventory is stale. Run node python/scripts/export-map.ts.\n");
    process.exitCode = 1;
  }
} else {
  writeFileSync(target, output);
}
