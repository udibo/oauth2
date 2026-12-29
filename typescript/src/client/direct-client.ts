import { rejectLegacyTime } from "../utils/_time-options.ts";
import {
  isSecretPlaceholder,
  Secret,
  type SecretInput,
} from "../models/secret.ts";
import { markUpstream } from "../_upstream.ts";
/**
 * OAuth2 client that talks to the authorization server directly and holds the
 * resulting tokens (RFC 6749 + RFC 7636 PKCE + RFC 7009 revocation +
 * RFC 7662 introspection + RFC 8414 metadata + RFC 8628 device authorization).
 *
 * Works against any RFC-compliant authorization server. Use it for SPAs
 * without a Backend-for-Frontend, CLIs, mobile shells, and server-side apps —
 * anywhere this process is the one that keeps the access and refresh tokens.
 * When a BFF holds them instead, use `BffClient`.
 *
 * @module
 */

import { markClientErrors } from "./_mark-upstream.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
import {
  InvalidGrantError,
  isOAuth2Error,
  type OAuth2Error,
  ServerError,
} from "../errors.ts";
import type {
  AuthorizationServerMetadata,
  DeviceAuthorizationResponse,
} from "../models/responses.ts";
import type { IntrospectionResponse, TokenResponse } from "../models/token.ts";
import {
  challengeMethods,
  generateCodeVerifier,
  generateState,
} from "../utils/pkce.ts";
import { encodeBasicAuth } from "../utils/basic-auth.ts";
import { base64urlDecode } from "../utils/crypto.ts";
import { delay } from "../utils/_delay.ts";
import { sanitizeProviderText } from "../utils/text.ts";
import { safeReturnTo } from "../utils/url.ts";

import { reportsChallengeError } from "./_challenge.ts";
import {
  assertField,
  assertTokenResponse,
  type Endpoint,
  errorClassForCode,
  errorFromResponse,
  receiveJson,
  REQUEST_TIMEOUT_MS,
  sendGuarded,
} from "./_http.ts";

import {
  type BaseLoginOptions,
  type BaseOptions,
  type LogoutOptions,
  type LogoutRedirect,
  mergedHeaders,
  clientFetch,
  type OAuth2Client,
  type SessionState,
  SIGNED_OUT,
  type UserInfoClaims,
} from "./base.ts";
import {
  EventBus,
  type OAuth2ClientEvent,
  type OAuth2ClientEventListener,
} from "./events.ts";
import { SessionStorageAuthRequestStorage } from "./browser-storage.ts";
import {
  authorizationResponseIssuerProblem,
  issuerRefusal,
} from "./_issuer-refusal.ts";
import {
  authorizeParamNameRefusal,
  CLIENT_OWNED_AUTHORIZE_PARAMS,
  isClientOwnedAuthorizeParam,
} from "./_authorize-param-names.ts";
import {
  DEFAULT_DISCOVERY_TTL_MS,
  type DiscoveryCache,
} from "./discovery-cache.ts";
import { withTake } from "./_auth-request-storage.ts";
import {
  CLIENTS_WITH_ID_TOKEN_KEYS,
  ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
  ID_TOKEN_VERIFIED_BY_CALLER,
} from "./_id-token.ts";
import {
  DEFAULT_ID_TOKEN_ALGORITHMS,
  idTokenKeySet,
  type IdTokenKeySet,
  SUPPORTED_ID_TOKEN_ALGORITHMS,
  unsupportedIdTokenAlgorithms,
} from "../utils/_id-token-keys.ts";
import { idTokenClaimsProblem } from "../utils/_id-token-claims.ts";
import { readBoundedBody } from "../utils/_body.ts";
import { isPrivateNetworkHost } from "./_network.ts";
import { packageDeadlineSignal } from "../utils/_default-fetch.ts";
import {
  type AuthRequestStorage,
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
  type RefreshTokenStorage,
  type TokenBundle,
  type TokenStorage,
} from "./storage.ts";
import { createDpopProof, type DpopKey, generateDpopKey } from "./dpop.ts";

/**
 * Endpoints resolved via discovery or provided explicitly by the caller. Each
 * must be an `https:` URL; `http:` is accepted for a loopback host only
 * (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`). The constructor
 * refuses any other configured URL, and discovery refuses a document that
 * names one. `allowInsecureEndpoints` also accepts plain `http:` on other
 * hosts, for development and CI networks only.
 */
export interface AuthorizationServerEndpoints {
  /** URL of the authorization endpoint (required for the auth-code flow). */
  authorization?: string;
  /**
   * URL of the token endpoint. Required by every grant; methods that need it
   * throw a clear error if it is missing both here and from the server's
   * discovery metadata.
   */
  token?: string;
  /** URL of the revocation endpoint (RFC 7009). */
  revocation?: string;
  /** URL of the introspection endpoint (RFC 7662). */
  introspection?: string;
  /** URL of the device authorization endpoint (RFC 8628). */
  deviceAuthorization?: string;
  /** URL of the OIDC userinfo endpoint. */
  userInfo?: string;
  /** URL of the OIDC end-session endpoint (for logout redirect). */
  endSession?: string;
  /**
   * URL of the issuer's JWKS (`jwks_uri`), the keys every `id_token` this
   * client receives must be signed with. Required, or
   * {@link DirectClientOptions.idTokenKeys}, when `authorization` or
   * `deviceAuthorization` is set, since those flows return ID tokens.
   */
  jwks?: string;
}

const ENDPOINT_METADATA_FIELDS = {
  authorization: "authorization_endpoint",
  token: "token_endpoint",
  revocation: "revocation_endpoint",
  introspection: "introspection_endpoint",
  deviceAuthorization: "device_authorization_endpoint",
  userInfo: "userinfo_endpoint",
  endSession: "end_session_endpoint",
  jwks: "jwks_uri",
} as const satisfies Record<
  keyof AuthorizationServerEndpoints,
  keyof AuthorizationServerMetadata
>;

/**
 * Thrown by a {@link DirectClient} built with `allowPrivateNetwork: false`
 * for a request it refuses to send: one to a host on a private network, or
 * to a URL whose host it cannot read. Nothing was sent.
 *
 * @example
 * ```ts
 * import { DirectClient, PrivateNetworkRefusedError } from "@udibo/oauth2/client";
 *
 * const client = new DirectClient({
 *   clientId: "app",
 *   issuer: "https://auth.example.com",
 *   allowPrivateNetwork: false,
 * });
 * try {
 *   await client.fetch("http://169.254.169.254/latest/meta-data");
 * } catch (error) {
 *   if (error instanceof PrivateNetworkRefusedError) console.warn(error.message);
 * }
 * ```
 */
export class PrivateNetworkRefusedError extends Error {
  /** Always `"PrivateNetworkRefusedError"`, so instances are recognizable across realms. */
  override readonly name = "PrivateNetworkRefusedError";
}

function clientSecretPosted(options: DirectClientOptions): boolean {
  const method = options.tokenEndpointAuthMethod;
  if (method === undefined) return false;
  if (method !== "client_secret_basic" && method !== "client_secret_post") {
    throw new TypeError(
      `tokenEndpointAuthMethod must be "client_secret_basic" or ` +
        `"client_secret_post", not ${JSON.stringify(method)}`,
    );
  }
  if (options.clientSecret === undefined) {
    throw new TypeError(
      "tokenEndpointAuthMethod needs a `clientSecret`: a public client " +
        "sends only its client_id",
    );
  }
  return method === "client_secret_post";
}

function usableTimeout(timeoutMs: number | undefined): number | undefined {
  if (timeoutMs === undefined) return undefined;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError("timeoutMs must be a positive number of milliseconds");
  }
  return timeoutMs;
}

function isLoopbackHost(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname === "[::1]" ||
    /^127(?:\.\d{1,3}){3}$/.test(hostname)
  );
}

function unsafeEndpointReason(
  value: unknown,
  allowInsecure: boolean,
): string | undefined {
  if (typeof value !== "string" || !URL.canParse(value)) {
    return "is not an absolute URL";
  }
  const url = new URL(value);
  if (url.protocol === "https:") return undefined;
  if (url.protocol === "http:") {
    if (allowInsecure || isLoopbackHost(url.hostname)) return undefined;
    return (
      "must use https; plain http is accepted for a loopback host only, " +
      "or on a private development or CI network with " +
      "`allowInsecureEndpoints: true`"
    );
  }
  return "must use https (or plain http where the client accepts it)";
}

function assertSafeConfiguredUrls(
  options: DirectClientOptions,
  allowInsecure: boolean,
): void {
  if (options.issuer !== undefined) {
    const reason = unsafeEndpointReason(options.issuer, allowInsecure);
    if (reason) {
      throw new TypeError(
        `issuer ${JSON.stringify(options.issuer)} ${reason}. The client ` +
          "fetches its discovery document, which names every endpoint, from " +
          "the issuer.",
      );
    }
  }
  for (const [name, value] of Object.entries(options.endpoints ?? {})) {
    if (value === undefined) continue;
    const reason = unsafeEndpointReason(value, allowInsecure);
    if (reason) {
      throw new TypeError(
        `endpoints.${name} ${JSON.stringify(value)} ${reason}. The client ` +
          "sends credentials to its endpoints and navigates the browser to " +
          "two of them.",
      );
    }
  }
}

/**
 * Refuses, at construction, ID token settings that would leave a token
 * unverifiable: explicit endpoints that can return an ID token without a key
 * source or an expected issuer, or an algorithm the package cannot verify.
 */
function assertIdTokenSettings(options: DirectClientOptions): void {
  const { endpoints, idTokenKeys, expectedIssuer, issuer } = options;
  if (issuer !== undefined && expectedIssuer !== undefined) {
    throw new TypeError(
      "pass `expectedIssuer` only with `endpoints`; with `issuer` the " +
        "discovered issuer is checked",
    );
  }
  if (idTokenKeys !== undefined && endpoints?.jwks !== undefined) {
    throw new TypeError(
      "pass either `endpoints.jwks` or `idTokenKeys`, not both",
    );
  }
  if (
    expectedIssuer !== undefined &&
    (typeof expectedIssuer !== "string" || expectedIssuer === "")
  ) {
    // An empty expected issuer would accept a signed token whose `iss` is "".
    throw new TypeError("expectedIssuer must be a non-empty issuer identifier");
  }
  const unsupported = unsupportedIdTokenAlgorithms(
    options.idTokenAlgorithms ?? [],
  );
  if (unsupported.length > 0) {
    throw new TypeError(
      `idTokenAlgorithms: "${unsupported[0]}" cannot be verified; use ` +
        `${SUPPORTED_ID_TOKEN_ALGORITHMS.join(" or ")}`,
    );
  }
  if (
    issuer === undefined &&
    expectedIssuer === undefined &&
    (idTokenKeys !== undefined || endpoints?.jwks !== undefined)
  ) {
    throw new TypeError(
      "an ID token key source without `issuer` needs `expectedIssuer`, the " +
        "issuer an ID token's `iss` must equal",
    );
  }
  if (options.idTokenAlgorithms?.length === 0) {
    throw new TypeError("idTokenAlgorithms must name at least one algorithm");
  }
  if (
    endpoints !== undefined &&
    (endpoints.authorization !== undefined ||
      endpoints.deviceAuthorization !== undefined)
  ) {
    if (endpoints.jwks === undefined && idTokenKeys === undefined) {
      throw new TypeError(
        "endpoints with `authorization` or `deviceAuthorization` return ID " +
          "tokens, which must be verified: set `endpoints.jwks` (the " +
          "issuer's jwks_uri) or `idTokenKeys`",
      );
    }
    if (expectedIssuer === undefined) {
      throw new TypeError(
        "endpoints with `authorization` or `deviceAuthorization` need " +
          "`expectedIssuer`, the issuer an ID token's `iss` must equal",
      );
    }
  }
}

function idTokenRefused(detail: string): OAuth2Error {
  return markUpstream(
    new ServerError(
      "the authorization server returned an id_token that did not verify " +
        "(OpenID Connect Core 1.0 §3.1.3.7)",
      { cause: new Error(detail) },
    ),
  );
}

function logoutTokenRefused(detail: string): OAuth2Error {
  return markUpstream(
    new ServerError(
      "the logout_token did not verify (OpenID Connect Back-Channel Logout 1.0 §2.6)",
      { cause: new Error(detail) },
    ),
  );
}

const BACKCHANNEL_LOGOUT_EVENT =
  "http://schemas.openid.net/event/backchannel-logout";
const LOGOUT_TOKEN_TYPES: readonly string[] = [
  "jwt",
  "application/jwt",
  "logout+jwt",
  "application/logout+jwt",
];

/**
 * Who a verified back-channel `logout_token` says to sign out: the subject,
 * the provider session, or both. At least one is set.
 */
export interface LogoutTokenSubject {
  /** The `sub` claim: every session of this subject when no `sid` is given. */
  sub?: string;
  /** The `sid` claim: only the session with this provider session id. */
  sid?: Secret;
}

function jwsHeaderAlg(token: string): string | undefined {
  const [header] = token.split(".");
  try {
    const parsed: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(
        base64urlDecode(header ?? ""),
      ),
    );
    const alg = (parsed as { alg?: unknown } | null)?.alg;
    return typeof alg === "string" ? alg : undefined;
  } catch {
    return undefined;
  }
}

function assertSafeDiscoveredEndpoints(
  meta: AuthorizationServerMetadata,
  allowInsecure: boolean,
): void {
  for (const field of Object.values(ENDPOINT_METADATA_FIELDS)) {
    const value: unknown = meta[field];
    if (value === undefined || value === null || value === "") continue;
    const reason = unsafeEndpointReason(value, allowInsecure);
    if (reason) {
      throw markUpstream(
        new ServerError(
          `the discovery document's ${field} ${JSON.stringify(value)} ` +
            `${reason}. None of the document was adopted.`,
        ),
      );
    }
  }
}

function assertSafeLoginOrigin(
  origin: string | undefined,
  allowInsecure: boolean,
): void {
  if (origin === undefined) return;
  const reason = unsafeEndpointReason(origin, allowInsecure);
  if (reason) {
    throw new TypeError(
      `login origin ${JSON.stringify(origin)} ${reason}. The authorize URL ` +
        "the browser navigates to is moved to this origin.",
    );
  }
}

function assertNoClientOwnedAuthorizeParams(
  params: Record<string, string> | undefined,
  option: string,
): void {
  for (const name of Object.keys(params ?? {})) {
    const refusal = authorizeParamNameRefusal(name);
    if (refusal === "malformed") {
      throw new TypeError(
        `${option} may not use ${JSON.stringify(name)} as an ` +
          "authorize-parameter name: a name is letters, digits, `_` and `-` " +
          "only. An authorization server may fold a dot, a space or a " +
          "bracket onto `_`, or trim padding, and read the name as one the " +
          "client owns.",
      );
    }
    if (refusal === undefined) continue;
    throw new TypeError(
      `${option} may not set the authorize parameter ${JSON.stringify(name)}. ` +
        `The client owns ${CLIENT_OWNED_AUTHORIZE_PARAMS.join(", ")}: it ` +
        "mints or derives them for each sign-in, and a value supplied beside " +
        "them could redirect the authorization code, break the PKCE binding " +
        "or replace the state the callback is matched on. Use the `scope` " +
        "and `redirectUri` options for those two.",
    );
  }
}

/** Options accepted by {@link DirectClient}. */
export interface DirectClientOptions extends BaseOptions {
  /** OAuth2 client identifier. */
  clientId: string;
  /**
   * The client secret, sent via HTTP Basic auth on token-endpoint calls.
   *
   * Supplying one makes this a **confidential** client, which unlocks
   * {@link DirectClient.getClientCredentialsToken} and
   * {@link DirectClient.introspect}. **Omit the property** for a **public**
   * client (a browser or a native app, where a secret cannot be kept) — those
   * require refresh-token rotation with reuse detection on the server side.
   *
   * `clientSecret: undefined` reads as omitted, so a wrapper can forward an
   * optional secret. An **empty string** is a construction error rather than a
   * request for a public client — nobody spells "public" `""`, so it is a
   * variable that resolved to blank. Note that `clientSecret: getEnv("X")`
   * with `X` unset therefore yields a *public* client; require it at the
   * source if the deployment must be confidential.
   */
  clientSecret?: SecretInput;
  /**
   * How a confidential client sends its secret to the token, revocation,
   * introspection and device authorization endpoints (RFC 6749 §2.3.1):
   * `client_secret_basic` (HTTP Basic, the default) or `client_secret_post`
   * (`client_id` and `client_secret` in the form body). Match the method the
   * client is registered for. Needs a `clientSecret`; a public client sends
   * only its `client_id`.
   *
   * @default "client_secret_basic"
   */
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
  /**
   * How long each request may take, in milliseconds. A request to the
   * authorization server (discovery, token, revocation, introspection,
   * device authorization, UserInfo) that passes it fails with a
   * {@link TemporarilyUnavailableError} whose `cause` is the timeout; without
   * the option they wait 10 seconds. A resource request
   * {@link DirectClient.fetch} sends rejects with the `fetch`
   * implementation's `TimeoutError`; without the option it waits as long as
   * that implementation does. The deadline covers reading the body too, so
   * a long download or stream through `fetch` is cut off when it passes.
   */
  timeoutMs?: number;
  /**
   * Set `false` when the issuer or endpoints can come from untrusted input,
   * such as dynamic discovery: the client then refuses, with a
   * {@link PrivateNetworkRefusedError} and before sending anything, a request
   * to `localhost`, a `*.localhost` name, an IP literal that is not publicly
   * routable, or a URL whose host it cannot read, for the issuer, every
   * configured or discovered endpoint and {@link DirectClient.fetch} targets.
   * No redirect to another origin is followed: discovery follows one only
   * within the issuer's origin, other authorization-server requests refuse
   * every redirect, and `fetch` sends with
   * `redirect: "manual"`, whatever the caller asked, and hands the redirect
   * back unfollowed. Other host names are not resolved, so a name that
   * resolves to a private address is not caught; where that matters, also
   * pass a `fetch` whose connections are limited to public addresses.
   *
   * @default true
   */
  allowPrivateNetwork?: boolean;
  /** Registered redirect URI; required for the auth-code flow. */
  redirectUri?: string;
  /** Default scope string to request when none is passed explicitly. */
  scope?: string;
  /**
   * Extra query parameters every {@link DirectClient.login} sends on the
   * authorize URL, such as an API `audience` or an RFC 8707 `resource`. They
   * reach every sign-in the client starts, including the ones `<RequireAuth>`
   * and `useOAuth2().login()` start, which cannot pass per-call parameters.
   * A call's own {@link LoginOptions.prompt} and
   * {@link LoginOptions.extraParams} win over a default of the same name.
   *
   * The names {@link LoginOptions.extraParams} reserves are refused here too,
   * when the client is constructed. Behind a `HonoBff`, pin `max_age` in the
   * BFF's own `extraParams` instead, which is where the callback's
   * `auth_time` check reads it from.
   */
  authorizationParams?: Record<string, string>;
  /**
   * Issuer URL. If provided, endpoints come from the issuer's discovery
   * document, fetched on first use and re-fetched once it expires (see
   * {@link DirectClient.discover}). Mutually exclusive with `endpoints`.
   */
  issuer?: string;
  /** Explicit endpoint URLs, bypassing discovery. */
  endpoints?: AuthorizationServerEndpoints;
  /**
   * The issuer an `id_token`'s `iss`, and an `iss` on the authorization
   * response (RFC 9207), must equal when `endpoints` are given.
   * Compared only, never fetched: discovery stays off. Required with
   * `endpoints` that include `authorization` or `deviceAuthorization`, since
   * a key set can serve more than one issuer. With `issuer`, the discovered
   * issuer is used and this must be left out. An empty string is refused.
   */
  expectedIssuer?: string;
  /**
   * A key set (`{ keys: [...] }`, JWK objects) every `id_token` must be
   * signed with, in place of fetching `endpoints.jwks` or the discovered
   * `jwks_uri`. For an in-process issuer, tests, or a deployment that cannot
   * reach the issuer's JWKS. Rotation is then the application's job.
   */
  idTokenKeys?: { keys: readonly JsonWebKey[] };
  /**
   * The `alg` values an `id_token` may be signed with; `ES256` and `RS256`
   * by default. Opt in to `EdDSA` for Ed25519 keys (`OKP` JWKs with
   * `crv: "Ed25519"`) on runtimes with Ed25519 support in Web Crypto.
   * Add `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` to accept a
   * post-quantum ID token from an issuer that signs with one; their keys must
   * be RFC 9964 `AKP` JWKs naming the same `alg`, and verifying them needs a
   * runtime whose Web Crypto supports ML-DSA, such as Node.js 24.7 or later.
   * With `issuer`, only those the discovery document also lists in
   * `id_token_signing_alg_values_supported` (when it lists any) are accepted.
   * Symmetric algorithms and `none` are never accepted.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * const client = new DirectClient({
   *   clientId: "web-app",
   *   issuer: "https://auth.example.com",
   *   redirectUri: "https://app.example.com/callback",
   *   idTokenAlgorithms: ["ML-DSA-44", "ES256"],
   * });
   * ```
   */
  idTokenAlgorithms?: readonly string[];
  /**
   * Accept plain `http:` URLs on any host for the `issuer`, the configured
   * and discovered endpoints, and {@link LoginOptions.origin}. For local
   * development and CI only, such as an authorization server reached by its
   * container name (`http://idp:9000`) on a private network: tokens, codes
   * and client credentials then travel unencrypted. Never enable it in
   * production. Every other scheme (`javascript:`, `data:`, `ftp:`, …), a
   * relative URL and a malformed URL stay refused. Defaults to `false`, which
   * accepts plain `http:` for a loopback host only (`localhost`,
   * `*.localhost`, `127.0.0.0/8`, `[::1]`).
   */
  allowInsecureEndpoints?: boolean;
  /**
   * Cache the discovery result is read from and written to, shared with any
   * other client given the same instance. Without one, metadata is cached on
   * this client only — a server that builds a client per request then
   * re-fetches discovery on every request. `MemoryDiscoveryCache` is the
   * ready-made implementation.
   */
  discoveryCache?: DiscoveryCache;
  /** Access-token storage. Defaults to {@link MemoryTokenStorage}. */
  tokenStorage?: TokenStorage;
  /**
   * Refresh-token storage.
   *
   * In a browser document it defaults to {@link MemoryRefreshTokenStorage},
   * which the tab loses on reload; pass `IndexedDBRefreshTokenStorage` to keep
   * it. Outside a browser there is no default: a sign-in or device
   * authorization that would store a refresh token throws a `TypeError` until
   * one is passed. Pass storage that outlives the process, such as a database
   * or the operating system's keychain, or {@link MemoryRefreshTokenStorage}
   * for a single process, tests and local development. Client-credentials
   * use needs none.
   */
  refreshTokenStorage?: RefreshTokenStorage;
  /**
   * Where a pending sign-in (`state` → PKCE verifier, return-to) waits for
   * its callback.
   *
   * In a browser document it defaults to
   * {@link SessionStorageAuthRequestStorage}, which survives the navigation
   * to the authorization server and back. Outside a browser there is no
   * default: {@link DirectClient.login} and
   * {@link DirectClient.exchangeAuthorizationCode} throw a `TypeError` unless
   * this or their per-call `authRequestStorage` is given, because the
   * callback can reach a different instance than the one that started the
   * sign-in. Pass storage every instance shares, a per-request store on each
   * call, or {@link MemoryAuthRequestStorage} for a single process, tests and
   * local development. Client-credentials use needs none.
   */
  authRequestStorage?: AuthRequestStorage;
  /**
   * Max age of a pending auth-request (`state`) record before
   * {@link DirectClient.exchangeAuthorizationCode} rejects it as stale, in ms.
   * Bounds the callback replay window. Both default storages also expire
   * records older than this; a storage you pass expires records by its own
   * rules. Defaults to 10 minutes; set `Infinity` to disable the check.
   */
  authRequestTtlMs?: number;
  /**
   * Bind the tokens this client receives to a key it holds, with DPoP
   * (RFC 9449). `{}` generates a non-extractable key on first use and keeps
   * it in memory for the client's lifetime; `{ key }` uses yours.
   *
   * Every token request then carries a proof, and requests made through
   * {@link DirectClient.fetch} and {@link DirectClient.getUserInfo} send a
   * DPoP-bound token as `Authorization: DPoP` with a proof for that request.
   * A server that answers `use_dpop_nonce` gets one retry with its nonce. A
   * server that ignores the proof returns a bearer token, which is then used
   * as one.
   *
   * A public client's refresh token is bound to the key too, so a refresh
   * token kept across restarts needs the same key: persist the
   * {@link DpopKey} with it (a non-extractable `CryptoKey` can be stored in
   * IndexedDB) and pass it here.
   */
  dpop?: { key?: DpopKey };
  /**
   * Time source for token expiry, discovery caching, device-flow deadlines,
   * auth-request ages and DPoP proofs. Defaults to {@linkcode systemClock}.
   */
  clock?: Clock;
}

/** What {@link DirectClient.getAuthorizationHeaders} describes. */
export interface AuthorizedRequest {
  /** The request method. Defaults to `GET`. */
  method?: string;
  /** The absolute URL the request goes to. */
  url: string;
}

/** Options accepted by {@link DirectClient.login}. */
export interface LoginOptions extends BaseLoginOptions {
  /**
   * Where to go after sign-in. Stored with the pending request as given, so
   * the caller's own policy applies: `HonoBff` validates it with its
   * `maxReturnToLength` and `defaultReturnTo`, and `<RequireAuth>` passes it
   * through `safeReturnTo`. {@link DirectClient.handleAuthorizationCallback}
   * hands it back through `safeReturnTo`, so a browser app with no BFF never
   * navigates off-site; {@link DirectClient.exchangeAuthorizationCode}
   * returns it unchanged.
   */
  returnTo?: string;
  /** Override the default scope string. */
  scope?: string;
  /** OIDC `prompt` parameter. */
  prompt?: string;
  /**
   * Extra query parameters to set on the authorize URL, over any
   * {@link DirectClientOptions.authorizationParams} default of the same name.
   *
   * The parameters the client owns are refused, matched case-insensitively:
   * `response_type`, `client_id`, `redirect_uri`, `state`, `code_challenge`
   * and `code_challenge_method` are minted for the sign-in in progress;
   * `scope` has its own option, which is also the value recorded with the
   * pending request; `nonce` is neither sent nor verified by this client; and
   * `request` / `request_uri` (RFC 9101) would supersede all of the above.
   * A name with any character other than letters, digits, `_` and `-` is
   * refused too, since a server may fold `redirect.uri` or `" state"` onto an
   * owned name. The same owned names are dropped from the configured
   * authorization endpoint's own query string.
   */
  extraParams?: Record<string, string>;
  /**
   * Override the origin (scheme + host) of the authorize endpoint and the
   * `redirect_uri` for THIS call, keeping their configured paths. Lets one
   * build-once client serve multiple deployment origins (preview URLs,
   * per-application subdomains) — e.g. the Hono BFF passes the trusted request
   * origin so sign-in works on whichever host the request arrived at. The
   * callback returns to the same origin, so the matching `exchange` call is
   * given the same origin. Held to the endpoint scheme rule: `https:`, or
   * `http:` for a loopback host (any host with
   * {@link DirectClientOptions.allowInsecureEndpoints}).
   */
  origin?: string;
  /**
   * Store the pending authorization request here instead of in the client's
   * configured `authRequestStorage`, for THIS call. Lets a server bind the
   * record to the request it belongs to — a per-request cookie store, or a
   * per-application table — rather than sharing one process-wide store. The
   * matching `exchangeAuthorizationCode` call MUST be given a storage that
   * can read the record back.
   */
  authRequestStorage?: AuthRequestStorage;
  /**
   * Override the `redirect_uri` for THIS call (used verbatim, not retargeted
   * by `origin`). Lets a Backend-for-Frontend derive `redirect_uri` from its
   * mounted callback path instead of restating it in the client config. The
   * matching `exchangeAuthorizationCode` call MUST be given the same value
   * (RFC 6749 §4.1.3 — the token-exchange `redirect_uri` must match
   * authorize).
   */
  redirectUri?: string;
}

/** Result of {@link DirectClient.login}. */
export interface AuthorizationRedirect {
  /** Fully-built authorize URL for the caller to navigate to. */
  url: string;
  /** Opaque `state` value the callback will echo back. */
  state: string;
}

/** Options accepted by {@link DirectClient.verifyAuthorizationResponseIssuer}. */
export interface VerifyIssuerOptions {
  /**
   * The origin {@link DirectClient.login} retargeted the authorize URL at, if
   * any. The issuer moved to that origin, path kept, is accepted as well as
   * the discovered one.
   */
  origin?: string;
}

/** Result of {@link DirectClient.handleAuthorizationCallback}. */
export interface AuthorizationCallbackResult {
  /** Token bundle saved on the client. */
  tokens: TokenBundle;
  /** `returnTo` that was recorded when `login` ran. */
  returnTo?: string;
}

/** Options accepted by {@link DirectClient.startDeviceAuthorization}. */
export interface DeviceAuthorizationOptions {
  /** Override the default scope string requested for the device grant. */
  scope?: string;
}

/** Options accepted by {@link DirectClient.pollDeviceToken}. */
export interface PollDeviceTokenOptions {
  /** Minimum seconds between polls. Defaults to the RFC 8628 fallback of 5. */
  intervalSeconds?: number;
  /**
   * Unix ms at which polling should give up, from the response's
   * `expires_in`. Without it, polling gives up 30 minutes after it starts.
   */
  expiresAtMs?: number;
  /** Abort signal to cancel polling. */
  signal?: AbortSignal;
}

const DEFAULT_DEVICE_POLL_LIFETIME_MS = 30 * 60_000;

/** Generic token introspection response. */
export type IntrospectionResult = IntrospectionResponse;

/** Options accepted by {@link DirectClient.exchangeRefreshToken}. */
export interface RefreshExchangeOptions {
  /**
   * The origin the session signed in at, when {@link LoginOptions.origin}
   * retargeted it. An `id_token` whose `iss` is the issuer moved to that
   * origin is accepted as well as the discovered one.
   */
  origin?: string;
  /**
   * The session's current `id_token`. A refreshed `id_token` must keep its
   * `iss` and `sub` (OpenID Connect Core 1.0 §12.2), or the refresh is refused.
   */
  idToken?: SecretInput;
}

/** Options accepted by the low-level exchange primitives. */
export interface ExchangeOptions {
  /** Retarget the configured `redirect_uri` at this origin. */
  origin?: string;
  /** Use this `redirect_uri` verbatim. */
  redirectUri?: string;
  /** Read the pending auth-request record from here. */
  authRequestStorage?: AuthRequestStorage;
}

/** Result of the low-level exchange primitives. */
export interface ExchangeResult {
  /** The token bundle, not persisted to this client's storage. */
  tokens: TokenBundle;
  /** The refresh token the server issued with this response, if any. */
  refreshToken?: Secret;
  /** `returnTo` recorded at authorize time, for the code exchange. */
  returnTo?: string;
  /**
   * {@link AuthRequestRecord.maxAgeSeconds} as recorded at authorize time, for the
   * code exchange. Absent when the record carries none.
   */
  maxAgeSeconds?: number | null;
  /**
   * {@link AuthRequestRecord.scopeForwarded} as recorded at authorize time,
   * for the code exchange. Absent when the record carries none.
   */
  scopeForwarded?: boolean;
  /**
   * {@link AuthRequestRecord.replacesSession} as recorded at authorize time,
   * for the code exchange. Absent when the record carries none.
   */
  replacesSession?: Secret;
  /** The raw token-endpoint response. */
  raw: TokenResponse;
}

const REFRESH_SKEW_MS = 30_000;
const MAX_DPOP_NONCE_ORIGINS = 32;

/**
 * OAuth2 client that drives the standard grants against an authorization
 * server and keeps the tokens in its own storage.
 *
 * Public vs confidential is decided by whether `clientSecret` was supplied:
 * with a secret the client authenticates via HTTP Basic (RFC 6749 §2.3.1) and
 * may use `client_credentials` and introspection; without one it sends
 * `client_id` in the body and is limited to the grants a public client may
 * run.
 *
 * **Advanced — multi-session servers.**
 * {@link exchangeAuthorizationCode} and {@link exchangeRefreshToken} are
 * lower-level variants that bypass this client's token storage and event bus.
 * They exist so server-side adapters (e.g. the Hono BFF) can drive many
 * concurrent sessions through a single shared client without their tokens
 * clobbering each other. SPA / mobile / CLI consumers should never reach for
 * them — call {@link handleAuthorizationCallback} and {@link refresh}
 * instead.
 *
 * @example SPA with PKCE against a discovered issuer
 * ```ts
 * import {
 *   DirectClient,
 *   IndexedDBRefreshTokenStorage,
 * } from "@udibo/oauth2/client";
 *
 * const client = new DirectClient({
 *   clientId: "spa",
 *   issuer: "https://auth.example.com",
 *   redirectUri: "https://app.example.com/callback",
 *   scope: "openid profile",
 *   refreshTokenStorage: new IndexedDBRefreshTokenStorage({ clientId: "spa" }),
 * });
 *
 * const { url } = await client.login({ returnTo: "/dashboard" });
 * location.assign(url);
 * ```
 *
 * @example Confidential client issuing a machine token
 * ```ts
 * import { DirectClient } from "@udibo/oauth2/client";
 *
 * const client = new DirectClient({
 *   clientId: "worker",
 *   clientSecret: process.env.CLIENT_SECRET!,
 *   endpoints: { token: "https://auth.example.com/token" },
 * });
 *
 * const tokens = await client.getClientCredentialsToken({ scope: "jobs:run" });
 * ```
 */
export class DirectClient implements OAuth2Client {
  readonly #events = new EventBus();
  /** The configured `fetch`, or the global one resolved at call time. */
  protected readonly fetchImpl: typeof fetch;
  readonly #clock: Clock;
  readonly #clientId: string;
  readonly #clientSecret?: Secret;
  readonly #redirectUri?: string;
  readonly #scope?: string;
  readonly #authorizationParams: Readonly<Record<string, string>>;
  readonly #issuer?: string;
  readonly #discoveryCache?: DiscoveryCache;
  readonly #tokenStorage: TokenStorage;
  readonly #refreshTokenStorage?: RefreshTokenStorage;
  readonly #authRequestStorage?: AuthRequestStorage;
  readonly #authRequestTtlMs: number;
  readonly #allowInsecureEndpoints: boolean;
  readonly #postsClientSecret: boolean;
  readonly #timeoutMs?: number;
  readonly #allowPrivateNetwork: boolean;
  readonly #dpop: boolean;
  #dpopKey?: Promise<DpopKey>;
  readonly #dpopNonces = new Map<string, string>();

  #endpoints: AuthorizationServerEndpoints;
  readonly #expectedIssuer?: string;
  readonly #idTokenAlgorithms: readonly string[];
  readonly #idTokenKeys: IdTokenKeySet;
  readonly #hasIdTokenKeySource: boolean;
  readonly #callerVerifiesIdTokens: boolean;
  #metadata?: AuthorizationServerMetadata;
  #metadataExpiresAt = 0;
  #discoveryPromise?: Promise<AuthorizationServerMetadata>;
  #refreshPromise?: Promise<Secret>;
  #refreshSnapshot?: { version?: number };
  #sessionVersion = 0;
  #sessionWrites: Promise<void> = Promise.resolve();
  #callbackPromises = new Map<string, Promise<AuthorizationCallbackResult>>();

  /**
   * Builds a client for one OAuth2 client registration.
   *
   * @param options Must carry `clientId`, plus either `issuer` (endpoints come
   * from discovery) or `endpoints` (discovery is skipped). Supply
   * `clientSecret` for a confidential client; **omit the property entirely**
   * for a public one.
   * @throws {TypeError} when both `endpoints` and `issuer` are supplied (they
   * are mutually exclusive), when `clientSecret` is an empty string, when
   * `authorizationParams` names a parameter the client owns or uses a name
   * with characters other than letters, digits, `_` and `-`, or when the
   * `issuer` or an `endpoints` URL is not `https:` (`http:` is accepted for a
   * loopback host, or any host with `allowInsecureEndpoints`).
   * @throws {Error} when a secret is supplied in a document context, where it
   * would ship to every visitor in the bundle.
   */
  constructor(options: DirectClientOptions) {
    this.fetchImpl = clientFetch(options.fetch);
    this.#clock = options.clock ?? systemClock;
    if (options.endpoints && options.issuer) {
      throw new TypeError("pass either `endpoints` or `issuer`, not both");
    }
    assertUsableSecret(Secret.optional(options.clientSecret));
    this.#postsClientSecret = clientSecretPosted(options);
    this.#timeoutMs = usableTimeout(options.timeoutMs);
    this.#allowPrivateNetwork = options.allowPrivateNetwork !== false;
    assertNoClientOwnedAuthorizeParams(
      options.authorizationParams,
      "authorizationParams",
    );
    this.#allowInsecureEndpoints = options.allowInsecureEndpoints === true;
    assertSafeConfiguredUrls(options, this.#allowInsecureEndpoints);
    this.#authorizationParams = { ...options.authorizationParams };
    this.#clientId = options.clientId;
    this.#clientSecret = Secret.optional(options.clientSecret);
    this.#redirectUri = options.redirectUri;
    this.#scope = options.scope;
    this.#issuer = options.issuer;
    this.#discoveryCache = options.discoveryCache;
    this.#endpoints = { ...options.endpoints };
    this.#tokenStorage = options.tokenStorage ?? new MemoryTokenStorage();
    this.#refreshTokenStorage =
      options.refreshTokenStorage ?? browserRefreshTokenStorage();
    this.#authRequestTtlMs = options.authRequestTtlMs ?? 10 * 60 * 1000;
    this.#authRequestStorage =
      withTake(options.authRequestStorage) ??
      browserAuthRequestStorage(this.#authRequestTtlMs, this.#clock);
    this.#dpop = options.dpop !== undefined;
    const dpopKey = options.dpop?.key;
    if (dpopKey !== undefined) this.#dpopKey = Promise.resolve(dpopKey);
    assertIdTokenSettings(options);
    this.#callerVerifiesIdTokens =
      (options as { [ID_TOKEN_VERIFIED_BY_CALLER]?: unknown })[
        ID_TOKEN_VERIFIED_BY_CALLER
      ] === true;
    this.#expectedIssuer = options.expectedIssuer;
    this.#idTokenAlgorithms =
      options.idTokenAlgorithms ?? DEFAULT_ID_TOKEN_ALGORITHMS;
    this.#hasIdTokenKeySource =
      options.idTokenKeys !== undefined ||
      options.issuer !== undefined ||
      options.endpoints?.jwks !== undefined;
    if (this.#hasIdTokenKeySource) CLIENTS_WITH_ID_TOKEN_KEYS.add(this);
    this.#idTokenKeys = idTokenKeySet({
      label: "the authorization server",
      source:
        options.idTokenKeys === undefined
          ? { jwksUri: () => this.#jwksUri() }
          : { keys: options.idTokenKeys.keys },
      fetch: (input, init) => this.fetchImpl(input, init),
      clock: { now: () => this.#clock.now() },
      algorithms: this.#idTokenAlgorithms,
      timeoutMs: this.#timeoutMs ?? REQUEST_TIMEOUT_MS,
      readText: async (res, what, maxBytes) => {
        const bytes = await readBoundedBody(res, maxBytes);
        if (!bytes) throw idTokenRefused(`${what} response is too large`);
        return new TextDecoder().decode(bytes);
      },
      fail: (message) => idTokenRefused(message),
    });
  }

  async #jwksUri(): Promise<string> {
    const url = await this.#endpoint("jwks");
    if (url === undefined) {
      throw idTokenRefused("the authorization server publishes no jwks_uri");
    }
    return url;
  }

  /**
   * Verifies an `id_token`: its signature against the issuer's keys, then
   * `iss`, `aud`, `azp`, `exp`, `iat` and `nbf` (OpenID Connect Core 1.0
   * §3.1.3.7, with {@link ID_TOKEN_CLOCK_TOLERANCE_SECONDS} of tolerance).
   * Every token response this client accepts has already passed this; call
   * it on an `id_token` obtained any other way before trusting its claims.
   *
   * @example
   * ```ts
   * import type { DirectClient } from "@udibo/oauth2/client";
   * declare const client: DirectClient;
   * declare const idToken: string;
   * const claims = await client.verifyIdToken(idToken);
   * console.log(claims.sub);
   * ```
   *
   * @param idToken A compact-serialized JWS.
   * @returns The verified claims.
   * @throws {ServerError} marked upstream, with one stable message, when the
   * token does not verify, its claims fail a rule, or the keys cannot be
   * fetched. Nothing from the token or the key response is in the message.
   */
  async verifyIdToken(idToken: string): Promise<UserInfoClaims> {
    return (await this.#verifyIdToken(idToken, {})) as UserInfoClaims;
  }

  async #verifyIdToken(
    idToken: unknown,
    { origin, original }: { origin?: string; original?: Secret },
  ): Promise<Record<string, unknown>> {
    if (!this.#hasIdTokenKeySource) {
      throw idTokenRefused(
        "this client has no key source for ID tokens; set endpoints.jwks or idTokenKeys",
      );
    }
    if (typeof idToken !== "string") {
      throw idTokenRefused("the id_token is not a string");
    }
    await this.#endpoint("token").catch(() => undefined);
    const offered = this.#metadata?.id_token_signing_alg_values_supported;
    const allowed = Array.isArray(offered)
      ? this.#idTokenAlgorithms.filter((alg) => offered.includes(alg))
      : this.#idTokenAlgorithms;
    const header = jwsHeaderAlg(idToken);
    if (header === undefined || !allowed.includes(header)) {
      throw idTokenRefused("the id_token's alg is not allowed");
    }
    const { claims } = await this.#idTokenKeys.verify(idToken);
    const issuer =
      this.#metadata?.issuer ?? this.#issuer ?? this.#expectedIssuer;
    if (issuer === undefined) {
      throw idTokenRefused("no issuer is known to check the id_token against");
    }
    const issuers = [issuer];
    if (origin) {
      issuers.push(issuerAtOrigin(issuer, origin));
    }
    let originalClaims: { iss: unknown; sub: unknown } | undefined;
    if (original) {
      try {
        const decoded = this.decodeIdToken(original.expose());
        originalClaims = { iss: decoded.iss, sub: decoded.sub };
      } catch {
        originalClaims = { iss: undefined, sub: undefined };
      }
    }
    const problem = idTokenClaimsProblem({
      claims,
      issuers,
      clientId: this.#clientId,
      leewaySeconds: ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
      now: this.#clock.now(),
      ...(originalClaims ? { original: originalClaims } : {}),
    });
    if (problem) throw idTokenRefused(problem.message);
    return claims;
  }

  /**
   * Verifies an OpenID Connect Back-Channel Logout `logout_token` with the
   * same keys and algorithms this client verifies ID tokens with: its
   * signature (a `typ` of `JWT` or `logout+jwt` when present), then `iss`,
   * `aud`, `iat`, `exp` and `nbf` with
   * {@link ID_TOKEN_CLOCK_TOLERANCE_SECONDS} of tolerance, the
   * back-channel logout `events` member, a `jti`, no `nonce`, and a `sub` or
   * `sid` (§2.6). It does not detect replay: record each `jti` after it
   * verifies when a repeat must be refused.
   *
   * @example
   * ```ts
   * import type { DirectClient } from "@udibo/oauth2/client";
   * declare const client: DirectClient;
   * declare const logoutToken: string;
   * const { sub, sid } = await client.verifyLogoutToken(logoutToken);
   * console.log(sub, sid);
   * ```
   *
   * @param logoutToken The compact JWS from the `logout_token` form field.
   * @returns The subject and provider session to sign out.
   * @throws {ServerError} marked upstream, with one stable message, when the
   * token does not verify or a rule fails, or the keys cannot be fetched.
   * Nothing from the token is in the message.
   */
  async verifyLogoutToken(logoutToken: string): Promise<LogoutTokenSubject> {
    if (!this.#hasIdTokenKeySource) {
      throw logoutTokenRefused(
        "this client has no key source; set endpoints.jwks or idTokenKeys",
      );
    }
    if (typeof logoutToken !== "string") {
      throw logoutTokenRefused("the logout_token is not a string");
    }
    await this.#endpoint("token").catch(() => undefined);
    const offered = this.#metadata?.id_token_signing_alg_values_supported;
    const allowed = Array.isArray(offered)
      ? this.#idTokenAlgorithms.filter((alg) => offered.includes(alg))
      : this.#idTokenAlgorithms;
    const header = jwsHeaderAlg(logoutToken);
    if (header === undefined || !allowed.includes(header)) {
      throw logoutTokenRefused("the logout_token's alg is not allowed");
    }
    let claims: Record<string, unknown>;
    try {
      ({ claims } = await this.#idTokenKeys.verify(logoutToken, {
        types: LOGOUT_TOKEN_TYPES,
      }));
    } catch (error) {
      const cause = error instanceof Error ? error.cause : undefined;
      throw logoutTokenRefused(
        cause instanceof Error ? cause.message : "the signature did not verify",
      );
    }
    const issuer =
      this.#metadata?.issuer ?? this.#issuer ?? this.#expectedIssuer;
    if (issuer === undefined) {
      throw logoutTokenRefused("no issuer is known to check the token against");
    }
    const problem = idTokenClaimsProblem({
      claims,
      issuers: [issuer],
      clientId: this.#clientId,
      azp: "ignore",
      leewaySeconds: ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
      now: this.#clock.now(),
    });
    if (problem) throw logoutTokenRefused(problem.message);
    const events = claims.events;
    if (
      typeof events !== "object" ||
      events === null ||
      Array.isArray(events) ||
      !Object.hasOwn(events, BACKCHANNEL_LOGOUT_EVENT)
    ) {
      throw logoutTokenRefused(
        "the events claim has no back-channel logout member",
      );
    }
    const event = (events as Record<string, unknown>)[BACKCHANNEL_LOGOUT_EVENT];
    if (typeof event !== "object" || event === null || Array.isArray(event)) {
      throw logoutTokenRefused(
        "the back-channel logout event is not an object",
      );
    }
    if (claims.nonce !== undefined) {
      throw logoutTokenRefused("a logout_token carries no nonce");
    }
    if (typeof claims.jti !== "string" || claims.jti === "") {
      throw logoutTokenRefused("the logout_token has no jti");
    }
    for (const name of ["sub", "sid"] as const) {
      const value = claims[name];
      if (value !== undefined && (typeof value !== "string" || value === "")) {
        throw logoutTokenRefused(`the ${name} claim is not a non-empty string`);
      }
    }
    if (isSecretPlaceholder(claims.sid)) {
      throw logoutTokenRefused("the sid claim is a redaction marker");
    }
    if (claims.sub === undefined && claims.sid === undefined) {
      throw logoutTokenRefused("the logout_token names neither sub nor sid");
    }
    return {
      ...(claims.sub === undefined ? {} : { sub: claims.sub as string }),
      ...(claims.sid === undefined
        ? {}
        : { sid: new Secret(claims.sid as string) }),
    };
  }

  /**
   * Subscribes to `authenticated` / `logged_out` / `token_refreshed` /
   * `error` events. Returns a function that removes the listener.
   */
  subscribe(listener: OAuth2ClientEventListener): () => void {
    return this.#events.subscribe(listener);
  }

  /** Publishes an event to every subscriber. */
  protected emit(event: OAuth2ClientEvent): void {
    this.#events.emit(event);
  }

  /** True when the client was given a secret and authenticates via Basic. */
  get isConfidential(): boolean {
    return this.#clientSecret !== undefined;
  }

  /** True when the client was given the `dpop` option and binds its tokens. */
  get usesDpop(): boolean {
    return this.#dpop;
  }

  /**
   * Fetches authorization-server metadata and caches it on the instance.
   *
   * Tries `.well-known/oauth-authorization-server` (RFC 8414) first, then
   * falls back to `.well-known/openid-configuration` (OIDC Discovery) — the
   * two use the same field names, and real IdPs serve one or the other, so
   * this works against any compliant server. **Lazy + cached**: it only runs
   * on the first endpoint use of an `issuer`-configured client (never at
   * construction), so there is no startup cost and no per-request fetch.
   * Concurrent calls share one in-flight request; a failure is not cached, so
   * a later call retries.
   *
   * **Re-resolution contract.** The document this client holds is never
   * permanent: every endpoint use re-resolves once the copy in hand is past
   * its expiry, so a long-lived client picks up a rotated `jwks_uri` or a
   * moved endpoint without a restart. Without a `discoveryCache` the copy
   * expires {@link DEFAULT_DISCOVERY_TTL_MS} after it was fetched. With one,
   * the cache owns freshness: the copy expires when the cache says its entry
   * does (the `expiresAtMs` it reports), so the client reads the cache once
   * per entry lifetime rather than once per endpoint lookup — a Redis- or
   * file-backed cache costs one round trip per TTL window, not one per call.
   * Either way expiry only schedules the *next* resolve; nothing re-fetches on
   * a timer, and a client that is idle past its expiry makes no requests.
   *
   * A server that builds a client per request should supply a
   * `discoveryCache`, or it re-fetches discovery on every request.
   *
   * @returns The server's metadata document.
   * @throws {Error} when the client was configured with explicit `endpoints`
   * rather than an `issuer` — there is nothing to discover.
   * @throws {TemporarilyUnavailableError} the last attempt's error when both
   * well-known paths fail because the server cannot be reached or its
   * response does not arrive in full before the deadline; `cause` is the
   * transport failure.
   * @throws {OAuth2Error} the last attempt's error when both well-known paths
   * fail otherwise: the server answers non-OK or with something other than a
   * JSON object, or reports an `issuer` other than the configured one.
   * @throws {ServerError} when the document names an endpoint that is not an
   * `https:` URL (`http:` is accepted for a loopback host, or any host with
   * `allowInsecureEndpoints`). Nothing from such
   * a document is adopted or cached.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * const client = new DirectClient({
   *   clientId: "cli",
   *   issuer: "https://auth.example.com",
   * });
   * const meta = await client.discover();
   * ```
   */
  discover(): Promise<AuthorizationServerMetadata> {
    if (this.#hasFreshMetadata()) return Promise.resolve(this.#metadata!);
    if (this.#discoveryPromise) return this.#discoveryPromise;

    const issuer = this.#issuer;
    if (!issuer) {
      throw new Error(
        "discovery requires `issuer` in options; pass explicit `endpoints` " +
          "to skip discovery.",
      );
    }

    const cache = this.#discoveryCache;
    const promise = (async () => {
      if (cache) {
        const entry = await cache.resolve(issuer, () =>
          this.#fetchMetadata(issuer),
        );
        rejectLegacyTime(entry, "expiresAt", "Ms");
        return this.#adoptMetadata(entry.metadata, entry.expiresAtMs);
      }
      const meta = await this.#fetchMetadata(issuer);
      return this.#adoptMetadata(
        meta,
        this.#clock.now() + DEFAULT_DISCOVERY_TTL_MS,
      );
    })();
    this.#discoveryPromise = promise;
    const clear = () => {
      if (this.#discoveryPromise === promise) {
        this.#discoveryPromise = undefined;
      }
    };
    promise.then(clear, clear);
    return promise;
  }

  #adoptMetadata(
    metadata: AuthorizationServerMetadata,
    expiresAt: number,
  ): AuthorizationServerMetadata {
    assertSafeDiscoveredEndpoints(metadata, this.#allowInsecureEndpoints);
    this.#metadata = metadata;
    this.#metadataExpiresAt = expiresAt;
    this.#endpoints = {
      ...this.#endpoints,
      ...metadataToEndpoints(metadata),
    };
    return metadata;
  }

  #hasFreshMetadata(): boolean {
    return (
      this.#metadata !== undefined &&
      this.#clock.now() < this.#metadataExpiresAt
    );
  }

  async #fetchMetadata(issuer: string): Promise<AuthorizationServerMetadata> {
    this.#assertNetworkAllowed(issuer);
    const issuerBase = issuer.endsWith("/") ? issuer : `${issuer}/`;
    const wellKnownPaths = [
      ".well-known/oauth-authorization-server",
      ".well-known/openid-configuration",
    ];
    let lastError: unknown;
    let document: AuthorizationServerMetadata | undefined;
    for (const path of wellKnownPaths) {
      const url = new URL(path, issuerBase).toString();
      try {
        const res = await sendGuarded(
          (input, init) => this.fetchImpl(input, init),
          url,
          { headers: { Accept: "application/json" } },
          "discovery endpoint",
          {
            redirect: "same-origin",
            timeoutMs: this.#timeoutMs,
          },
        );
        const meta = await receiveJson(res, "discovery endpoint");
        assertIssuer(meta, issuer);
        document = meta as unknown as AuthorizationServerMetadata;
        break;
      } catch (error) {
        lastError = error;
      }
    }
    if (!document)
      throw lastError ?? markUpstream(new ServerError("discovery failed"));
    assertSafeDiscoveredEndpoints(document, this.#allowInsecureEndpoints);
    return document;
  }

  /** Last-seen authorization server metadata, if discovery has run. */
  get metadata(): AuthorizationServerMetadata | undefined {
    return this.#metadata;
  }

  /**
   * The configured authorization endpoint URL, if known **synchronously** —
   * set explicitly via `endpoints.authorization`, or learned from a previous
   * {@link discover}. `undefined` for an issuer-only client that has not
   * discovered yet.
   *
   * Exposed so a Backend-for-Frontend can recognize an in-flight authorize URL
   * (e.g. to decide whether to *resume* it or *start* a fresh login) without
   * re-running discovery. See `HonoBff.loginContinuation`.
   */
  get authorizationEndpoint(): string | undefined {
    return this.#endpoints.authorization;
  }

  /**
   * The configured OIDC end-session endpoint URL, if known **synchronously** —
   * set explicitly via `endpoints.endSession`, or learned from a previous
   * {@link discover}. `undefined` when the server advertises none.
   *
   * Exposed so a Backend-for-Frontend can drive RP-Initiated Logout (redirect
   * to the OP's end-session endpoint) without re-running discovery. See
   * `HonoBffOptions.rpInitiatedLogout`.
   */
  get endSessionEndpoint(): string | undefined {
    return this.#endpoints.endSession;
  }

  /**
   * This client's `client_id`.
   *
   * Exposed for the requests that identify the client without authenticating
   * it — RP-Initiated Logout's `client_id`, which is how the OP knows whose
   * registered `post_logout_redirect_uris` to check when no `id_token_hint` is
   * available. It is a public identifier, never a credential.
   */
  get clientId(): string {
    return this.#clientId;
  }

  /**
   * The configured `redirect_uri`, or `undefined` when none was given.
   *
   * Exposed so a Backend-for-Frontend behind a TLS-terminating proxy can
   * take the application's public origin from configuration rather than from
   * a request URL that reports the proxy's plain-HTTP hop. See
   * `HonoBffOptions.rpInitiatedLogout`.
   */
  get redirectUri(): string | undefined {
    return this.#redirectUri;
  }

  async #endpoint<K extends keyof AuthorizationServerEndpoints>(
    key: K,
  ): Promise<AuthorizationServerEndpoints[K]> {
    if (this.#issuer && !this.#hasFreshMetadata()) await this.discover();
    const value = this.#endpoints[key];
    if (typeof value === "string") this.#assertNetworkAllowed(value);
    return value;
  }

  #assertNetworkAllowed(url: string | URL): void {
    if (this.#allowPrivateNetwork) return;
    const base = (globalThis as { location?: { href?: unknown } }).location
      ?.href;
    let hostname: string;
    try {
      hostname = new URL(url, typeof base === "string" ? base : undefined)
        .hostname;
    } catch {
      throw new PrivateNetworkRefusedError(
        `refusing a request to ${String(url)}: it is not an absolute URL, ` +
          "so its host cannot be checked, and the client was built with " +
          "`allowPrivateNetwork: false`",
      );
    }
    if (isPrivateNetworkHost(hostname)) {
      throw new PrivateNetworkRefusedError(
        `refusing a request to ${hostname}: it is on a private network and ` +
          "the client was built with `allowPrivateNetwork: false`",
      );
    }
  }

  async #requireEndpoint<K extends keyof AuthorizationServerEndpoints>(
    key: K,
  ): Promise<string> {
    const value = await this.#endpoint(key);
    if (typeof value !== "string") {
      throw new Error(`${String(key)} endpoint is not configured`);
    }
    return value;
  }

  #resolveRedirectUri(options: {
    origin?: string;
    redirectUri?: string;
  }): string | undefined {
    if (options.redirectUri) return options.redirectUri;
    if (this.#redirectUri && options.origin) {
      return withOrigin(this.#redirectUri, options.origin);
    }
    return this.#redirectUri;
  }

  /**
   * Builds the PKCE-protected authorize URL and persists the verifier under
   * the returned `state`. Navigate the browser to `url`; the callback route
   * then calls {@link handleAuthorizationCallback}. Non-browser callers can
   * use the URL for out-of-band flows.
   *
   * @param options `returnTo` is stored with the pending request as given
   * and handed back by the callback. The caller owns its policy: a BFF
   * validates it with its own cap and fallback, and
   * {@link handleAuthorizationCallback} applies `safeReturnTo` on the way
   * out. The remaining fields let a server retarget the
   * authorize URL, override `redirect_uri`, or bind the pending request to a
   * per-request store.
   * @returns The authorize URL and the `state` the callback will echo back.
   * @throws {TypeError} outside a browser when neither the client nor this
   * call has an `authRequestStorage`, or when `extraParams` names a parameter
   * the client owns or uses a name with characters other than letters,
   * digits, `_` and `-`, or when `origin` is not an `https:` origin (`http:`
   * is accepted for a loopback host, or any host with
   * `allowInsecureEndpoints`).
   * @throws {Error} when no authorization endpoint is configured or
   * discoverable.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * const client = new DirectClient({
   *   clientId: "spa",
   *   endpoints: {
   *     authorization: "https://auth.example.com/authorize",
   *     token: "https://auth.example.com/token",
   *     jwks: "https://auth.example.com/jwks",
   *   },
   *   expectedIssuer: "https://auth.example.com",
   *   redirectUri: "https://app.example.com/callback",
   * });
   * const { url, state } = await client.login({ returnTo: "/dashboard" });
   * ```
   */
  async login(options: LoginOptions = {}): Promise<AuthorizationRedirect> {
    assertNoClientOwnedAuthorizeParams(options.extraParams, "extraParams");
    assertSafeLoginOrigin(options.origin, this.#allowInsecureEndpoints);
    const authRequestStorage =
      withTake(options.authRequestStorage) ?? this.#requireAuthRequestStorage();
    const baseAuthEndpoint = await this.#requireEndpoint("authorization");
    const authEndpoint = options.origin
      ? withOrigin(baseAuthEndpoint, options.origin)
      : baseAuthEndpoint;
    const redirectUri = this.#resolveRedirectUri(options);

    const state = generateState();
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = await challengeMethods.S256(codeVerifier);
    const scope = options.scope ?? this.#scope;

    await authRequestStorage.set(state, {
      codeVerifier: new Secret(codeVerifier),
      returnTo: options.returnTo,
      scope,
      createdAtMs: this.#clock.now(),
    });

    const url = new URL(authEndpoint);
    for (const name of new Set(url.searchParams.keys())) {
      if (isClientOwnedAuthorizeParam(name)) {
        url.searchParams.delete(name);
      }
    }
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.#clientId);
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    if (redirectUri) url.searchParams.set("redirect_uri", redirectUri);
    if (scope) url.searchParams.set("scope", scope);
    const extraParams = {
      ...this.#authorizationParams,
      ...(options.prompt ? { prompt: options.prompt } : {}),
      ...options.extraParams,
    };
    for (const [key, value] of Object.entries(extraParams)) {
      url.searchParams.set(key, value);
    }
    return { url: url.toString(), state };
  }

  /**
   * Completes the auth-code flow: reads `code` + `state` from the callback
   * URL, exchanges the code at the token endpoint, persists the token bundle,
   * and emits `authenticated`.
   *
   * A duplicate call with the same `code` while the first is still in flight
   * (a React strict-mode double mount) returns the first call's promise rather
   * than redeeming the single-use code twice. A call after it settles redeems
   * again, and fails.
   *
   * The response's `iss` is checked first, error responses included, as
   * {@link verifyAuthorizationResponseIssuer} describes. A refused response
   * is never redeemed.
   *
   * @param params The callback's response parameters, such as
   * `new URL(location.href).searchParams`, or the body of a `form_post` response.
   * @param options The `origin` given to {@link login}, when it retargeted
   * the authorize URL, so the issuer at that origin is accepted as `iss`.
   * @returns The persisted tokens and the `returnTo` recorded at login,
   * passed through `safeReturnTo` again so a value that is not an in-app
   * path comes back as `/`.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {OAuth2Error} when the callback carries `?error=…`, or the token
   * exchange fails. A code with a typed class, such as `login_required`
   * (`LoginRequiredError`), is thrown as that class.
   * @throws {InvalidRequestError} when the response's `iss` is refused.
   * @throws {TypeError} when `params` is not a `URLSearchParams`, when
   * `code` or `state` is missing, or outside a
   * browser when the client has no `authRequestStorage` or no
   * `refreshTokenStorage`; checked before the pending request is claimed.
   * @throws {InvalidGrantError} when `state` is unknown or expired.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   * import { safeReturnTo } from "@udibo/oauth2/url";
   *
   * declare const client: DirectClient;
   * const { returnTo } = await client.handleAuthorizationCallback(
   *   new URL(location.href).searchParams,
   * );
   * location.replace(safeReturnTo(returnTo));
   * ```
   */
  handleAuthorizationCallback(
    params: URLSearchParams,
    options: VerifyIssuerOptions = {},
  ): Promise<AuthorizationCallbackResult> {
    if (!(params instanceof URLSearchParams)) {
      return Promise.reject(notSearchParams());
    }
    const { origin } = options;

    const error = params.get("error");
    if (error) return this.#rejectAuthorizationError(error, params, origin);

    try {
      this.#requireAuthRequestStorage();
      this.#requireRefreshTokenStorage();
    } catch (error) {
      return Promise.reject(error);
    }

    const code = params.get("code");
    const state = params.get("state");
    if (!code) return Promise.reject(new TypeError("callback missing `code`"));
    if (!state) {
      return Promise.reject(new TypeError("callback missing `state`"));
    }

    const existing = this.#callbackPromises.get(code);
    if (existing) return existing;

    const promise = this.#exchangeCode(code, state, params, origin);
    this.#callbackPromises.set(code, promise);
    const cleanup = () =>
      queueMicrotask(() => this.#callbackPromises.delete(code));
    promise.then(cleanup, cleanup);
    return promise;
  }

  async #rejectAuthorizationError(
    code: string,
    params: URLSearchParams,
    origin: string | undefined,
  ): Promise<never> {
    const error =
      (await this.#issuerRefusal(params, origin)) ??
      authorizationResponseError(code, params);
    this.emit({ type: "error", error });
    throw error;
  }

  async #exchangeCode(
    code: string,
    state: string,
    params: URLSearchParams,
    origin: string | undefined,
  ): Promise<AuthorizationCallbackResult> {
    const version = ++this.#sessionVersion;
    const refusal = await this.#issuerRefusal(params, origin);
    if (refusal) {
      this.emit({ type: "error", error: refusal });
      throw refusal;
    }
    const result = await this.exchangeAuthorizationCode(code, state);
    const tokens = await this.#saveTokens(result.raw, version);
    this.emit({ type: "authenticated", tokens });
    return { tokens, returnTo: inAppReturnTo(result.returnTo) };
  }

  /**
   * Checks an authorization response's `iss` parameter (RFC 9207), which
   * tells a client that signs in with more than one authorization server
   * which of them answered. {@link handleAuthorizationCallback} calls it; a
   * server that completes the flow with {@link exchangeAuthorizationCode}
   * calls it first, on every response, error responses included.
   *
   * For a client configured with an `issuer`, it refuses an `iss` that is
   * not exactly the discovered issuer, an `iss` given more than once, and a
   * missing `iss` when the metadata advertises
   * `authorization_response_iss_parameter_supported: true`. A missing `iss`
   * is accepted from a server that does not advertise it. A client
   * configured with `endpoints` compares a given `iss` with its
   * `expectedIssuer`, and accepts every response when it has none.
   *
   * @param params The callback's response parameters, such as
   * `new URL(location.href).searchParams`, or the body of a `form_post` response.
   * @param options The `origin` the authorize URL was retargeted at, if any.
   * @throws {InvalidRequestError} when the response is refused.
   * @throws {ServerError} when discovery fails.
   * @throws {TemporarilyUnavailableError} when the discovery endpoint cannot
   * be reached.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * declare const client: DirectClient;
   * declare const callbackUrl: string;
   * await client.verifyAuthorizationResponseIssuer(
   *   new URL(callbackUrl).searchParams,
   * );
   * ```
   */
  async verifyAuthorizationResponseIssuer(
    params: URLSearchParams,
    options: VerifyIssuerOptions = {},
  ): Promise<void> {
    if (!(params instanceof URLSearchParams)) throw notSearchParams();
    const refusal = await this.#issuerRefusal(params, options.origin);
    if (refusal) throw refusal;
  }

  async #issuerRefusal(
    params: URLSearchParams,
    origin?: string,
  ): Promise<OAuth2Error | undefined> {
    const metadata = this.#issuer ? await this.discover() : undefined;
    const issuer = metadata?.issuer ?? this.#expectedIssuer;
    if (issuer === undefined) return undefined;
    const accepted = [issuer];
    if (origin) accepted.push(issuerAtOrigin(issuer, origin));
    const problem = authorizationResponseIssuerProblem(
      params.getAll("iss"),
      accepted,
      metadata?.authorization_response_iss_parameter_supported === true,
    );
    return problem === undefined ? undefined : issuerRefusal(problem);
  }

  /**
   * **Advanced (BFF / multi-session servers).** SPA, mobile, and CLI consumers
   * should call {@link handleAuthorizationCallback} instead — that variant
   * persists the token bundle to this client's storage and emits the
   * `authenticated` event the React adapter listens for.
   *
   * Exchanges an authorization code for tokens **without persisting them**.
   * Used by server-side adapters that manage their own per-session storage
   * (e.g. the Hono BFF, which keeps tokens in a `SessionStore` keyed by an
   * HttpOnly cookie). Calling this from a single-session client splits the
   * token state across this client's storage and the caller's external store,
   * so refresh, revocation, and logout all stop working as expected.
   *
   * The verifier and `returnTo` are claimed under `state` before the token
   * call, so the record is consumed whether or not the exchange succeeds and
   * two callbacks racing on one `state` reach the token endpoint at most once
   * (atomically so for a storage that implements
   * {@link AuthRequestStorage.take}). Emits nothing — the caller owns session
   * semantics. It does not see the response's `iss`: call
   * {@link verifyAuthorizationResponseIssuer} before it.
   *
   * @param code The authorization code from the callback.
   * @param state The `state` the callback echoed back.
   * @param options Per-call `redirect_uri` and auth-request storage overrides,
   * which must match what {@link login} was given.
   * @returns The tokens, the rotated refresh token, and the recorded
   * `returnTo`, plus the raw response.
   * @throws {TypeError} outside a browser when neither the client nor this
   * call has an `authRequestStorage`.
   * @throws {InvalidGrantError} when `state` is unknown or older than
   * `authRequestTtlMs`.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {ServerError} when the response carries an `id_token` that is not
   * a JWT, or whose `iss` (the issuer, or the issuer at `origin`), `aud`
   * or `exp` fails OpenID Connect Core 1.0 §3.1.3.7.
   */
  async exchangeAuthorizationCode(
    code: string,
    state: string,
    options: ExchangeOptions = {},
  ): Promise<ExchangeResult> {
    const authRequestStorage =
      withTake(options.authRequestStorage) ?? this.#requireAuthRequestStorage();
    const record = await authRequestStorage.take(state);
    if (!record)
      throw markUpstream(new InvalidGrantError("unknown state parameter"));
    rejectLegacyTime(record, "createdAt", "Ms");
    if (!Number.isFinite(record.createdAtMs))
      throw new TypeError("Expected finite createdAtMs");
    rejectLegacyTime(record, "maxAge");
    if (
      this.#authRequestTtlMs !== Infinity &&
      this.#clock.now() - record.createdAtMs > this.#authRequestTtlMs
    ) {
      throw markUpstream(
        new InvalidGrantError("authorization request expired"),
      );
    }

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: record.codeVerifier.expose(),
    });
    const redirectUri = this.#resolveRedirectUri(options);
    if (redirectUri) body.set("redirect_uri", redirectUri);

    const raw = await this.#postToken(body, options.origin);
    return {
      tokens: responseToBundle(raw, this.#clock.now()),
      refreshToken: Secret.optional(raw.refresh_token),
      returnTo: record.returnTo,
      ...(record.maxAgeSeconds === undefined
        ? {}
        : { maxAgeSeconds: record.maxAgeSeconds }),
      ...(record.scopeForwarded === undefined
        ? {}
        : { scopeForwarded: record.scopeForwarded }),
      ...(Secret.is(record.replacesSession) ||
      typeof record.replacesSession === "string"
        ? { replacesSession: Secret.from(record.replacesSession) }
        : {}),
      raw,
    };
  }

  /**
   * **Advanced (BFF / multi-session servers).** SPA, mobile, and CLI consumers
   * should call {@link refresh} instead — that variant persists the rotated
   * bundle, dedupes concurrent calls, and emits `token_refreshed`.
   *
   * Exchanges a refresh token for a fresh bundle **without persisting** it.
   * Used by server-side adapters that manage their own per-session storage
   * (the Hono BFF's `attachToken` middleware calls this when refreshing on
   * expiry). Mixing this with this client's own token storage in a
   * single-session deployment leaves the two out of sync.
   *
   * Does not share the single-flight promise with {@link refresh} and emits
   * nothing — the caller owns concurrency control across its sessions.
   *
   * @param refreshToken The refresh token to redeem.
   * @param options The `origin` the session signed in at, if any.
   * @returns The new tokens, the rotated refresh token, and the raw response.
   * @throws {ServerError} when the response carries an `id_token` that does
   * not verify ({@link verifyIdToken}) or does not keep `options.idToken`'s
   * `iss` and `sub`.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {OAuth2Error} when the token endpoint rejects the grant.
   */
  async exchangeRefreshToken(
    refreshToken: SecretInput,
    options: RefreshExchangeOptions = {},
  ): Promise<ExchangeResult> {
    const raw = await this.#postToken(
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: Secret.from(refreshToken).expose(),
      }),
      options.origin,
      Secret.optional(options.idToken),
    );
    return {
      tokens: responseToBundle(raw, this.#clock.now()),
      refreshToken: Secret.optional(raw.refresh_token),
      raw,
    };
  }

  /**
   * Issues a token via the `client_credentials` grant, persists it, and emits
   * `authenticated`. For machine-to-machine calls where there is no user.
   *
   * @param options `scope` overrides the client's default scope string.
   * @returns The persisted token bundle.
   * @throws {Error} when the client has no `clientSecret` — RFC 6749 §4.4
   * restricts this grant to confidential clients.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {OAuth2Error} when the token endpoint rejects the grant.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * declare const client: DirectClient;
   * const { accessToken } = await client.getClientCredentialsToken({
   *   scope: "jobs:run",
   * });
   * ```
   */
  async getClientCredentialsToken(
    options: { scope?: string } = {},
  ): Promise<TokenBundle> {
    if (!this.isConfidential) {
      throw new Error(
        "client_credentials requires a confidential client; construct the " +
          "DirectClient with a `clientSecret`.",
      );
    }
    const body = new URLSearchParams({ grant_type: "client_credentials" });
    const scope = options.scope ?? this.#scope;
    if (scope) body.set("scope", scope);
    const version = ++this.#sessionVersion;
    const tokens = await this.#saveTokens(await this.#postToken(body), version);
    this.emit({ type: "authenticated", tokens });
    return tokens;
  }

  /**
   * Refreshes the access token using the stored refresh token, persists the
   * result, and emits `token_refreshed`. Single-flight: concurrent callers
   * share one in-flight promise.
   *
   * If the refresh fails with `invalid_grant` (the token was revoked or, under
   * rotation, already consumed), all local token state is cleared and
   * `logged_out` is emitted so the framework adapter can redirect to login.
   * The exception is a refresh-token storage shared with another client (a
   * second tab on `IndexedDBRefreshTokenStorage`) that now holds a different
   * token, because the other client rotated it first: storage is left alone
   * and the refresh retries once with the newer token.
   *
   * A refresh that revives a session with no stored token bundle (a reload
   * that kept only the refresh token) emits `authenticated` after
   * `token_refreshed`, because it is the first time this client holds the
   * user's claims.
   *
   * Single-flight has one consequence worth knowing: a call that **joins** a
   * refresh already started by {@link renewSession} inherits that call's quiet
   * policy, so it will not emit `error` on a transport failure even though it
   * still rejects. The rejection, not the event, is the contract for a caller
   * that asked directly.
   *
   * A refresh-token storage that fails to read refuses the refresh: the
   * rejection carries the storage's own error, `error` is emitted, and the
   * stored session is left alone — a broken store is not evidence the grant
   * died.
   *
   * @returns The new access token.
   * @throws {InvalidGrantError} when no refresh token is stored, or the stored
   * one is dead.
   * @throws {Error} whatever the configured `RefreshTokenStorage` threw when
   * the read itself failed.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {OAuth2Error} when the token endpoint rejects the refresh for
   * another reason.
   */
  refresh(): Promise<Secret> {
    return this.#sharedRefresh(true);
  }

  #sharedRefresh(reportTransient: boolean): Promise<Secret> {
    if (
      this.#refreshPromise &&
      (this.#refreshSnapshot?.version === undefined ||
        this.#refreshSnapshot.version === this.#sessionVersion)
    )
      return this.#refreshPromise;
    const snapshot: { version?: number } = {};
    const promise = this.#doRefresh(reportTransient, snapshot);
    this.#refreshPromise = promise;
    this.#refreshSnapshot = snapshot;
    const clear = () => {
      if (this.#refreshPromise === promise) this.#refreshPromise = undefined;
    };
    promise.then(clear, clear);
    return promise;
  }

  async #doRefresh(
    reportTransient: boolean,
    snapshot: { version?: number },
  ): Promise<Secret> {
    const { version, refreshToken, idToken, revivesEmptyBundle } =
      await this.#mutateSession(async () => {
        const version = (snapshot.version = this.#sessionVersion);
        const refreshToken = await this.#readRefreshToken(reportTransient);
        const bundle = await Promise.resolve()
          .then(() => this.#tokenStorage.get())
          .catch(() => undefined);
        return {
          version,
          refreshToken,
          idToken: bundle?.idToken,
          revivesEmptyBundle:
            bundle === null || bundle?.accessToken.isEmpty === true,
        };
      });
    if (version !== this.#sessionVersion) {
      throw markUpstream(
        new InvalidGrantError("session changed during refresh"),
      );
    }
    if (!refreshToken) {
      throw markUpstream(new InvalidGrantError("no refresh token available"));
    }
    let presented = refreshToken;
    for (let attempt = 0; ; attempt++) {
      try {
        const response = await this.#postToken(
          new URLSearchParams({
            grant_type: "refresh_token",
            refresh_token: presented.expose(),
          }),
          undefined,
          idToken,
        );
        const tokens = await this.#saveTokens(response, version, true);
        this.emit({ type: "token_refreshed", tokens });
        if (revivesEmptyBundle) this.emit({ type: "authenticated", tokens });
        return tokens.accessToken;
      } catch (error) {
        if (version !== this.#sessionVersion) {
          throw markUpstream(
            new InvalidGrantError("session changed during refresh"),
          );
        }
        if (isOAuth2ErrorCode(error, "invalid_grant")) {
          const outcome = await this.#clearSessionUnlessReplaced(
            presented,
            version,
          );
          if (outcome.superseded) {
            throw markUpstream(
              new InvalidGrantError("session changed during refresh"),
            );
          }
          if (outcome.replacement === undefined) {
            this.emit({ type: "logged_out", reason: "invalid_grant" });
          } else if (attempt === 0) {
            presented = outcome.replacement;
            continue;
          }
        } else if (reportTransient) {
          this.emit({ type: "error", error });
        }
        throw error;
      }
    }
  }

  async #readRefreshToken(reportTransient: boolean): Promise<Secret | null> {
    try {
      return (await this.#refreshTokenStorage?.get()) ?? null;
    } catch (error) {
      if (reportTransient) this.emit({ type: "error", error });
      throw error;
    }
  }

  /**
   * Initiates the device authorization flow (RFC 8628 §3.1) for an input-
   * constrained device. Show the returned `user_code` and
   * `verification_uri`, then hand `device_code` to {@link pollDeviceToken}.
   *
   * @param options `scope` overrides the client's default scope string.
   * @returns The server's device authorization response.
   * @throws {TypeError} outside a browser when the client has no
   * `refreshTokenStorage` for the tokens {@link pollDeviceToken} will keep.
   * @throws {Error} when no device authorization endpoint is configured or
   * discoverable.
   * @throws {TemporarilyUnavailableError} when the device authorization
   * endpoint cannot be reached or its response does not arrive in full before
   * the deadline; `cause` is the transport failure.
   * @throws {OAuth2Error} when the server rejects the request.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * declare const client: DirectClient;
   * const grant = await client.startDeviceAuthorization();
   * console.log(`go to ${grant.verification_uri}, enter ${grant.user_code}`);
   * const tokens = await client.pollDeviceToken(grant.device_code, {
   *   intervalSeconds: grant.interval,
   *   expiresAtMs: Date.now() + grant.expires_in * 1000,
   * });
   * ```
   */
  async startDeviceAuthorization(
    options: DeviceAuthorizationOptions = {},
  ): Promise<DeviceAuthorizationResponse> {
    this.#requireRefreshTokenStorage();
    const endpoint = await this.#requireEndpoint("deviceAuthorization");
    const body = new URLSearchParams({ client_id: this.#clientId });
    const scope = options.scope ?? this.#scope;
    if (scope) body.set("scope", scope);
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };
    this.#applyClientAuth(headers, body);
    const grant = await this.#postForm(
      endpoint,
      headers,
      body,
      "device authorization endpoint",
    );
    assertField(grant, "device_code", "device authorization endpoint");
    return grant as unknown as DeviceAuthorizationResponse;
  }

  /**
   * Polls the token endpoint for a device-code exchange (RFC 8628 §3.4),
   * persists the tokens, and emits `authenticated`. Handles
   * `authorization_pending` (keep polling) and `slow_down` (add 5s to the
   * interval) automatically.
   *
   * @param deviceCode The `device_code` from
   * {@link startDeviceAuthorization}.
   * @param options Pass `intervalSeconds` and `expiresAtMs` from the device
   * authorization response so polling respects the server's advertised
   * minimum interval and deadline, and `signal` to cancel.
   * @returns The persisted token bundle.
   * @throws {TypeError} outside a browser when the client has no
   * `refreshTokenStorage`.
   * @throws The signal's `reason` (an `AbortError` unless the caller gave
   * another) when `signal` aborts.
   * @throws {AccessDeniedError} when the user declines.
   * @throws {InvalidGrantError} when `expiresAtMs`, or 30 minutes when it is
   * not given, passes before approval. A
   * server that reports the code expired first throws `ExpiredTokenError`
   * instead.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure. Polling stops on it.
   * @throws {OAuth2Error} on any other terminal error from the server.
   */
  async pollDeviceToken(
    deviceCode: string,
    options: PollDeviceTokenOptions = {},
  ): Promise<TokenBundle> {
    rejectLegacyTime(options, "interval");
    rejectLegacyTime(options, "expiresAt", "Ms");
    this.#requireRefreshTokenStorage();
    const version = ++this.#sessionVersion;
    let interval = Math.max(1, options.intervalSeconds ?? 5);
    const deadline =
      options.expiresAtMs ??
      this.#clock.now() + DEFAULT_DEVICE_POLL_LIFETIME_MS;

    for (;;) {
      if (options.signal?.aborted) {
        throw options.signal.reason;
      }
      if (this.#clock.now() >= deadline) {
        throw markUpstream(
          new InvalidGrantError("device code expired before authorization"),
        );
      }

      try {
        const response = await this.#postToken(
          new URLSearchParams({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: deviceCode,
            client_id: this.#clientId,
          }),
        );
        const tokens = await this.#saveTokens(response, version);
        this.emit({ type: "authenticated", tokens });
        return tokens;
      } catch (error) {
        if (isOAuth2ErrorCode(error, "authorization_pending")) {
          await pollDelay(interval * 1000, options.signal);
          continue;
        }
        if (isOAuth2ErrorCode(error, "slow_down")) {
          interval += 5;
          await pollDelay(interval * 1000, options.signal);
          continue;
        }
        throw error;
      }
    }
  }

  /**
   * Calls the introspection endpoint (RFC 7662) to ask the server whether a
   * token is still active and what it carries.
   *
   * @param token The token to introspect.
   * @param options `tokenTypeHint` tells the server which kind to look up
   * first.
   * @returns The introspection response; check `active`.
   * @throws {Error} when the client has no `clientSecret` — RFC 7662 requires
   * an authenticated caller.
   * @throws {TemporarilyUnavailableError} when the introspection endpoint
   * cannot be reached or its response does not arrive in full before the
   * deadline; `cause` is the transport failure.
   * @throws {OAuth2Error} when the endpoint rejects the request.
   */
  async introspect(
    token: string,
    options: { tokenTypeHint?: "access_token" | "refresh_token" } = {},
  ): Promise<IntrospectionResult> {
    if (!this.isConfidential) {
      throw new Error(
        "introspection requires a confidential client per RFC 7662; " +
          "construct the DirectClient with a `clientSecret`.",
      );
    }
    const endpoint = await this.#requireEndpoint("introspection");
    const body = new URLSearchParams({ token: Secret.from(token).expose() });
    if (options.tokenTypeHint) {
      body.set("token_type_hint", options.tokenTypeHint);
    }
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };
    this.#applyClientAuth(headers, body);
    const result = await this.#postForm(
      endpoint,
      headers,
      body,
      "introspection endpoint",
    );
    return result as unknown as IntrospectionResult;
  }

  /**
   * Calls the revocation endpoint (RFC 7009) to kill a token server-side.
   * Does not touch this client's storage — {@link logout} does both.
   *
   * @param token The token to revoke.
   * @param options `tokenTypeHint` tells the server which kind to look up
   * first.
   * @throws {Error} when no revocation endpoint is configured or discoverable.
   * @throws {TemporarilyUnavailableError} when the revocation endpoint cannot
   * be reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {OAuth2Error} when the endpoint rejects the request.
   */
  async revoke(
    token: SecretInput,
    options: { tokenTypeHint?: "access_token" | "refresh_token" } = {},
  ): Promise<void> {
    const endpoint = await this.#requireEndpoint("revocation");
    const body = new URLSearchParams({ token: Secret.from(token).expose() });
    if (options.tokenTypeHint) {
      body.set("token_type_hint", options.tokenTypeHint);
    }
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };
    this.#applyClientAuth(headers, body);
    const res = await sendGuarded(
      (input, init) => this.fetchImpl(input, init),
      endpoint,
      { method: "POST", headers, body },
      "revocation endpoint",
      { timeoutMs: this.#timeoutMs },
    );
    if (!res.ok) throw await errorFromResponse(res, "revocation endpoint");
    await res.body?.cancel();
  }

  /**
   * Fetches the OIDC userinfo endpoint with the current access token,
   * refreshing it first if it is close to expiry.
   *
   * @returns The claims the server returns.
   * @throws {Error} when no userinfo endpoint is configured or discoverable.
   * @throws {InvalidGrantError} when no usable token is stored and there is no
   * refresh token to mint one.
   * @throws {TemporarilyUnavailableError} when the token or userinfo endpoint
   * cannot be reached or its response does not arrive in full before the
   * deadline; `cause` is the transport failure.
   * @throws {OAuth2Error} when the refresh or the userinfo endpoint fails.
   * @throws {ServerError} when an ID token is stored and the response's `sub`
   * is not the ID token's (OpenID Connect Core 1.0 §5.3.2).
   */
  async getUserInfo(): Promise<UserInfoClaims> {
    return await this.#fetchUserInfo(false);
  }

  async #fetchUserInfo(quiet: boolean): Promise<UserInfoClaims> {
    const endpoint = await this.#requireEndpoint("userInfo");
    const tokens = await this.#currentTokens(quiet);
    const send = async () => {
      const res = await sendGuarded(
        (input, init) => this.fetchImpl(input, init),
        endpoint,
        {
          headers: {
            Accept: "application/json",
            ...(await this.#authorizationHeaders(tokens, "GET", endpoint)),
          },
        },
        "userinfo endpoint",
        { timeoutMs: this.#timeoutMs },
      );
      this.#recordDpopNonce(endpoint, res);
      return res;
    };
    let res = await send();
    if (tokens.tokenType === "DPoP" && asksForDpopNonce(res)) {
      await res.body?.cancel();
      res = await send();
    }
    const claims = await receiveJson(res, "userinfo endpoint");
    if (tokens.idToken) {
      const expected = this.decodeIdToken(tokens.idToken.expose()).sub;
      if (expected === undefined || claims.sub !== expected) {
        throw markUpstream(
          new ServerError(
            "the userinfo response's sub does not match the ID token's",
          ),
        );
      }
    }
    return claims;
  }

  /**
   * Does not verify: base64url-decodes an `id_token` payload and returns the
   * claims, checking nothing.
   *
   * Use it only on an `id_token` this client already accepted from its own
   * token endpoint, such as one held in a session, since every token response
   * is refused unless its `id_token` passes {@link verifyIdToken}. For a token
   * from any other source, call {@link verifyIdToken} instead.
   *
   * @param idToken A compact-serialized JWS.
   * @returns The decoded payload claims.
   * @throws {TypeError | RangeError | SyntaxError} on a token that isn't a
   * decodable JWS with a JSON payload. Callers that surface an authorization
   * server's response to a user should catch, since a broken or hostile
   * server controls this input.
   */
  decodeIdToken(idToken: string): UserInfoClaims {
    const parts = idToken.split(".");
    if (parts.length < 2) throw new TypeError("malformed id_token");
    const json = new TextDecoder().decode(base64urlDecode(parts[1]));
    return JSON.parse(json) as UserInfoClaims;
  }

  /**
   * Fetches with `Authorization: Bearer <access token>` attached, retrying
   * once after a silent {@link refresh} if the response is a `401` carrying
   * `WWW-Authenticate: … error="invalid_token"`.
   *
   * A DPoP-bound token is sent as `Authorization: DPoP <access token>` with a
   * `DPoP` proof for this request's method and URL, and a `401` asking for a
   * DPoP nonce is retried once with it.
   *
   * A `401` without that challenge is returned as-is — it means "not allowed",
   * not "token stale", and re-minting would not help.
   *
   * The stored access token is sent as-is, even when it has expired; recovery
   * depends on the resource server answering with that challenge. It is
   * attached to whatever URL you pass, so send only requests meant for the
   * APIs this token is for.
   *
   * @param input Request target, as for `fetch`. A `Request` keeps the headers
   * and body it was built with; it is cloned up front so the retry has an
   * unread body.
   * @param init Request options. A caller-set `Authorization` header wins, and
   * `init.headers` override same-named headers on a `Request` input.
   * @returns The response; the original `401` when no new token could be
   * minted. A transport failure on the retry itself rejects rather than
   * masquerading as the original `401`.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * declare const client: DirectClient;
   * const res = await client.fetch("https://api.example.com/items");
   * ```
   */
  async fetch(
    input: RequestInfo | URL,
    init: RequestInit = {},
  ): Promise<Response> {
    const stored = await this.#tokenStorage.get();
    const retryInput = input instanceof Request ? input.clone() : input;
    const first = await this.#fetchWithToken(input, init, stored);
    if (first.status !== 401) return first;

    if (
      !reportsChallengeError(
        first.headers.get("WWW-Authenticate"),
        stored?.tokenType ?? "Bearer",
        "invalid_token",
      )
    ) {
      return first;
    }

    let refreshed: TokenBundle;
    try {
      const accessToken = await this.refresh();
      refreshed = (await this.#tokenStorage.get()) ?? {
        accessToken,
        tokenType: "Bearer",
      };
    } catch {
      return first;
    }
    return await this.#fetchWithToken(retryInput, init, refreshed);
  }

  async #fetchWithToken(
    input: RequestInfo | URL,
    init: RequestInit,
    tokens: TokenBundle | null,
  ): Promise<Response> {
    this.#assertNetworkAllowed(input instanceof Request ? input.url : input);
    if (!this.#allowPrivateNetwork) init = { ...init, redirect: "manual" };
    if (this.#timeoutMs !== undefined) {
      init = {
        ...init,
        signal: packageDeadlineSignal(
          AbortSignal.timeout(this.#timeoutMs),
          init.signal ?? (input instanceof Request ? input.signal : undefined),
        ),
      };
    }
    const headers = mergedHeaders(input, init);
    if (!tokens || headers.has("Authorization")) {
      return await this.fetchImpl(input, { ...init, headers });
    }
    const method = (
      init.method ?? (input instanceof Request ? input.method : "GET")
    ).toUpperCase();
    const url = input instanceof Request ? input.url : String(input);
    const retryInput =
      tokens.tokenType === "DPoP" && input instanceof Request
        ? input.clone()
        : input;
    const send = async (target: RequestInfo | URL) => {
      const headers = mergedHeaders(target, init);
      for (const [name, value] of Object.entries(
        await this.#authorizationHeaders(tokens, method, url),
      )) {
        headers.set(name, value);
      }
      const res = await this.fetchImpl(target, { ...init, headers });
      this.#recordDpopNonce(url, res);
      return res;
    };
    const first = await send(input);
    if (tokens.tokenType !== "DPoP" || !asksForDpopNonce(first)) return first;
    await first.body?.cancel();
    return await send(retryInput);
  }

  /**
   * Revokes the stored refresh token (best effort), clears all local token
   * state, emits `logged_out`, and returns the OIDC end-session URL when the
   * server advertises one.
   *
   * The revocation is attempted even when clearing local storage fails, in
   * which case `logout` rejects with the storage's error and emits nothing.
   *
   * Best effort covers the reads too: a refresh-token store that cannot be
   * read skips the revocation, and a token store that cannot be read omits
   * `id_token_hint`, rather than failing the sign-out, because a client that
   * stays signed in locally because its store broke is the worse outcome.
   *
   * @param options `returnTo` becomes `post_logout_redirect_uri` on the
   * end-session URL.
   * @returns `{ url }` when the browser should visit the OP's end-session
   * endpoint to drop the upstream SSO session, `{}` when sign-out completed
   * locally.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * declare const client: DirectClient;
   * const { url } = await client.logout({ returnTo: "https://app.test/" });
   * if (url) location.assign(url);
   * ```
   */
  async logout(options: LogoutOptions = {}): Promise<LogoutRedirect> {
    const version = ++this.#sessionVersion;
    const refreshToken = await this.#readRefreshToken(false).catch(() => null);
    const idToken = await Promise.resolve()
      .then(() => this.#tokenStorage.get())
      .then(
        (tokens) => tokens?.idToken,
        () => undefined,
      );
    if (version !== this.#sessionVersion) return {};
    try {
      await this.#clearSession();
      this.emit({ type: "logged_out", reason: "user" });
    } finally {
      if (refreshToken) {
        try {
          if (await this.#endpoint("revocation")) {
            await this.revoke(refreshToken, { tokenTypeHint: "refresh_token" });
          } else {
            console.warn(
              "Skipped refresh token revocation during sign-out: no revocation endpoint",
            );
          }
        } catch {
          // Revocation remains best effort after clearing the session.
        }
      }
    }
    let endSession: string | undefined;
    try {
      endSession = await this.#endpoint("endSession");
    } catch {
      return {};
    }
    if (!endSession) return {};
    const url = new URL(endSession);
    if (idToken) url.searchParams.set("id_token_hint", idToken.expose());
    if (options.returnTo) {
      url.searchParams.set("post_logout_redirect_uri", options.returnTo);
    }
    return { url: url.toString() };
  }

  /**
   * The signed-in user's claims: the decoded `id_token` when one was issued,
   * otherwise the userinfo endpoint when one is configured, otherwise `null`.
   *
   * @returns The claims, or `null` when no token is stored or neither source
   * is available.
   */
  async getUser(): Promise<UserInfoClaims | null> {
    return await this.#resolveUser(false);
  }

  async #resolveUser(quiet: boolean): Promise<UserInfoClaims | null> {
    const tokens = await this.#tokenStorage.get();
    if (!tokens) return null;
    if (tokens.idToken) return this.decodeIdToken(tokens.idToken.expose());
    if (this.#endpoints.userInfo) return await this.#fetchUserInfo(quiet);
    return null;
  }

  /**
   * The session as this client sees it, derived from stored tokens — no
   * network call unless the claims come from a userinfo endpoint, which may
   * refresh the access token first.
   *
   * `isAuthenticated` requires a usable access token: a stored bundle whose
   * `accessToken` is non-empty and not past its expiry. A holder of a valid
   * token therefore still reads as signed in when the server issues neither an
   * `id_token` nor a userinfo endpoint, while an expired one reads as signed
   * out rather than leaving the UI authenticated over a dead token. An expired
   * bundle that a stored refresh token could still revive also reads as signed
   * in, with `sessionExpiresInSeconds: 0` — call {@link renewSession} to revive it.
   * So does a stored refresh token with no bundle at all, as after a reload
   * with `IndexedDBRefreshTokenStorage` and an in-memory access token; `user`
   * is `null` until the renewal stores a bundle.
   *
   * `logoutUrl` is always `null`: sign-out runs through {@link logout}, which
   * revokes and clears locally rather than sending the browser somewhere.
   *
   * Never rejects — a failure to resolve claims reports a signed-out session
   * and emits `error`, per {@link OAuth2Client.getSession}.
   *
   * @returns The current {@link SessionState}.
   */
  async getSession(): Promise<SessionState> {
    return await this.#session(false);
  }

  async #session(quiet: boolean): Promise<SessionState> {
    try {
      const tokens = await this.#tokenStorage.get();
      if (!tokens?.accessToken || tokens.accessToken.isEmpty) {
        if (!(await this.#refreshTokenStorage?.get())) return SIGNED_OUT;
        return {
          isAuthenticated: true,
          user: null,
          sessionExpiresInSeconds: 0,
          logoutUrl: null,
        };
      }
      if (tokens) rejectLegacyTime(tokens, "accessTokenExpiresAt", "Ms");
      const expiresIn = tokens.accessTokenExpiresAtMs
        ? Math.round((tokens.accessTokenExpiresAtMs - this.#clock.now()) / 1000)
        : null;
      if (expiresIn !== null && expiresIn <= 0) {
        const revivable = await this.#refreshTokenStorage?.get();
        if (!revivable) return SIGNED_OUT;
      }
      return {
        isAuthenticated: true,
        user: await this.#resolveUser(quiet),
        sessionExpiresInSeconds:
          expiresIn === null ? null : Math.max(0, expiresIn),
        logoutUrl: null,
      };
    } catch (error) {
      if (!quiet) this.emit({ type: "error", error });
      return SIGNED_OUT;
    }
  }

  /**
   * Refreshes the access token, then reports the resulting session.
   *
   * Never rejects: a dead grant has already cleared the session and emitted
   * `logged_out`, so the reported state is signed out, while a transient
   * network failure leaves the stored tokens — and the reported state — as
   * they were. Unlike {@link refresh}, nothing on this path emits `error`:
   * it runs on a background timer, and a blip the client will simply retry
   * must not paint a user-visible error over a session that is still perfectly
   * good. A dead grant still emits `logged_out`, because the UI does have to
   * react to that.
   *
   * "Transient" here means only "not `invalid_grant`", so a durable failure —
   * a rotated client secret answering `invalid_client`, or a token endpoint
   * returning `500` indefinitely — is retried silently for as long as the
   * timer runs. The session ends when the access token finally expires and a
   * request 401s, not when renewal starts failing. Subscribe to
   * `token_refreshed` if you need to notice renewals that stopped landing.
   *
   * **A client with no refresh token cannot renew.** That includes the
   * `client_credentials` case, where re-running the grant would be possible in
   * principle: doing it automatically is refused because a confidential client
   * that had signed a *user* in would silently swap that user's session for a
   * machine identity. Re-run {@link getClientCredentialsToken} yourself.
   *
   * @returns The {@link SessionState} after the refresh attempt.
   */
  async renewSession(): Promise<SessionState> {
    await this.#sharedRefresh(false).catch(() => {});
    return await this.#session(true);
  }

  /**
   * Returns a usable access token, refreshing first when the stored one is
   * within 30 seconds of expiry.
   *
   * Reach for this when you must attach `Authorization: Bearer <token>` to a
   * request {@link fetch} can't carry (a custom transport, a third-party SDK).
   * For ordinary HTTP calls prefer {@link fetch}, which attaches the token and
   * handles the 401/refresh dance for you.
   *
   * @returns The stored access token when it has no recorded expiry or more
   * than 30 seconds left, otherwise a freshly refreshed one.
   * @throws {InvalidGrantError} when a refresh is needed and no refresh token
   * is stored, or the stored one is dead.
   * @throws {TemporarilyUnavailableError} when the token endpoint cannot be
   * reached or its response does not arrive in full before the deadline;
   * `cause` is the transport failure.
   * @throws {OAuth2Error} when a needed refresh fails for another reason.
   */
  async getAccessToken(): Promise<Secret> {
    return (await this.#currentTokens(false)).accessToken;
  }

  /**
   * Returns the headers that authorize one request with the current access
   * token, refreshing first as {@link getAccessToken} does: `Authorization`
   * alone for a bearer token, or `Authorization: DPoP` and a `DPoP` proof for
   * this method and URL when the token is DPoP-bound.
   *
   * Reach for this instead of {@link getAccessToken} when a transport other
   * than {@link fetch} sends the request. A DPoP proof is good for one
   * request, so call it again for each one.
   *
   * @param request The method and absolute URL of the request to authorize.
   * @returns The headers to set on the request.
   * @throws {InvalidGrantError} when a refresh is needed and no refresh token
   * is stored, or the stored one is dead.
   * @throws {OAuth2Error} when a needed refresh fails for another reason.
   *
   * @example
   * ```ts
   * import { DirectClient } from "@udibo/oauth2/client";
   *
   * declare const client: DirectClient;
   * const headers = await client.getAuthorizationHeaders({
   *   method: "POST",
   *   url: "https://api.example.com/jobs",
   * });
   * ```
   */
  async getAuthorizationHeaders(
    request: AuthorizedRequest,
  ): Promise<Record<string, string>> {
    return await this.#authorizationHeaders(
      await this.#currentTokens(false),
      (request.method ?? "GET").toUpperCase(),
      request.url,
    );
  }

  async #currentTokens(quiet: boolean): Promise<TokenBundle> {
    const tokens = await this.#tokenStorage.get();
    if (tokens) rejectLegacyTime(tokens, "accessTokenExpiresAt", "Ms");
    if (
      tokens &&
      (!tokens.accessTokenExpiresAtMs ||
        tokens.accessTokenExpiresAtMs - REFRESH_SKEW_MS > this.#clock.now())
    ) {
      return tokens;
    }
    const accessToken = await this.#sharedRefresh(!quiet);
    return (
      (await this.#tokenStorage.get()) ?? {
        accessToken,
        tokenType: "Bearer",
      }
    );
  }

  async #authorizationHeaders(
    tokens: TokenBundle,
    method: string,
    url: string,
  ): Promise<Record<string, string>> {
    if (tokens.tokenType !== "DPoP") {
      return { Authorization: `Bearer ${tokens.accessToken.expose()}` };
    }
    return {
      Authorization: `DPoP ${tokens.accessToken.expose()}`,
      DPoP: await this.#dpopProof(method, url, tokens.accessToken.expose()),
    };
  }

  #requireDpopKey(): Promise<DpopKey> {
    this.#dpopKey ??= generateDpopKey().catch((error: unknown) => {
      this.#dpopKey = undefined;
      throw error;
    });
    return this.#dpopKey;
  }

  async #dpopProof(
    method: string,
    url: string,
    accessToken?: string,
  ): Promise<string> {
    if (!this.#dpop) {
      throw markUpstream(
        new ServerError(
          "the stored access token is DPoP-bound but this client has no `dpop` option",
        ),
      );
    }
    return await createDpopProof(
      await this.#requireDpopKey(),
      {
        method,
        url,
        accessToken,
        nonce: this.#dpopNonces.get(new URL(url).origin),
      },
      { clock: this.#clock },
    );
  }

  #recordDpopNonce(url: string, res: Response): void {
    const nonce = res.headers.get("DPoP-Nonce");
    if (!this.#dpop || !nonce) return;
    const { origin } = new URL(url);
    this.#dpopNonces.delete(origin);
    this.#dpopNonces.set(origin, nonce);
    if (this.#dpopNonces.size > MAX_DPOP_NONCE_ORIGINS) {
      this.#dpopNonces.delete(this.#dpopNonces.keys().next().value!);
    }
  }

  #requireAuthRequestStorage(): AuthRequestStorage {
    if (!this.#authRequestStorage) {
      throw new TypeError(MISSING_AUTH_REQUEST_STORAGE);
    }
    return this.#authRequestStorage;
  }

  #requireRefreshTokenStorage(): RefreshTokenStorage {
    if (!this.#refreshTokenStorage) {
      throw new TypeError(MISSING_REFRESH_TOKEN_STORAGE);
    }
    return this.#refreshTokenStorage;
  }

  #basicAuth(): string {
    return encodeBasicAuth(this.#clientId, this.#clientSecret!.expose());
  }

  #applyClientAuth(
    headers: Record<string, string>,
    body: URLSearchParams,
  ): void {
    if (this.isConfidential && this.#postsClientSecret) {
      body.set("client_id", this.#clientId);
      body.set("client_secret", this.#clientSecret!.expose());
    } else if (this.isConfidential) {
      headers.Authorization = this.#basicAuth();
      body.delete("client_id");
    } else if (!body.has("client_id")) {
      body.set("client_id", this.#clientId);
    }
  }

  async #postToken(
    body: URLSearchParams,
    origin?: string,
    original?: Secret,
  ): Promise<TokenResponse> {
    const endpoint = await this.#requireEndpoint("token");
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };
    this.#applyClientAuth(headers, body);
    const post = async () => {
      if (this.#dpop) headers.DPoP = await this.#dpopProof("POST", endpoint);
      return await this.#postForm(endpoint, headers, body, "token endpoint");
    };
    let response: Record<string, unknown>;
    try {
      response = await post();
    } catch (error) {
      if (!this.#dpop || !isUseDpopNonceError(error)) throw error;
      response = await post();
    }
    assertTokenResponse(response, "token endpoint");
    if (response.id_token !== undefined && !this.#callerVerifiesIdTokens) {
      await this.#verifyIdToken(response.id_token, {
        ...(origin === undefined ? {} : { origin }),
        ...(original === undefined ? {} : { original }),
      });
    }
    return response as unknown as TokenResponse;
  }

  async #postForm(
    endpoint: string,
    headers: Record<string, string>,
    body: URLSearchParams,
    what: Endpoint,
  ): Promise<Record<string, unknown>> {
    const res = await sendGuarded(
      (input, init) => this.fetchImpl(input, init),
      endpoint,
      {
        method: "POST",
        headers: { Accept: "application/json", ...headers },
        body,
      },
      what,
      { timeoutMs: this.#timeoutMs },
    );
    this.#recordDpopNonce(endpoint, res);
    return await receiveJson(res, what);
  }

  #saveTokens(
    response: TokenResponse,
    version: number,
    preserveRefreshToken = false,
  ): Promise<TokenBundle> {
    return this.#mutateSession(async () => {
      if (version !== this.#sessionVersion) {
        throw markUpstream(
          new InvalidGrantError("session changed during token exchange"),
        );
      }
      const bundle = responseToBundle(response, this.#clock.now());
      await this.#tokenStorage.set(bundle);
      if (response.refresh_token) {
        await this.#refreshTokenStorage?.set(
          new Secret(response.refresh_token),
        );
      } else if (!preserveRefreshToken) {
        await this.#refreshTokenStorage?.clear();
      }
      if (version !== this.#sessionVersion) {
        throw markUpstream(
          new InvalidGrantError("session changed during token exchange"),
        );
      }
      if (!preserveRefreshToken) {
        this.#sessionVersion++;
      }
      return bundle;
    });
  }

  #mutateSession<T>(mutate: () => Promise<T>): Promise<T> {
    const operation = this.#sessionWrites.then(mutate);
    this.#sessionWrites = operation.then(
      () => undefined,
      () => undefined,
    );
    return operation;
  }

  #clearSession(): Promise<void> {
    this.#sessionVersion++;
    return this.#mutateSession(() => this.#clearStores());
  }

  #clearSessionUnlessReplaced(
    presented: Secret,
    version: number,
  ): Promise<{ superseded?: true; replacement?: Secret }> {
    return this.#mutateSession(async () => {
      const stored = await Promise.resolve()
        .then(() => this.#refreshTokenStorage?.get())
        .catch(() => null);
      if (version !== this.#sessionVersion) return { superseded: true };
      if (stored && !stored.equals(presented)) return { replacement: stored };
      this.#sessionVersion++;
      await this.#clearStores();
      return {};
    });
  }

  async #clearStores(): Promise<void> {
    await this.#tokenStorage.clear();
    await this.#refreshTokenStorage?.clear();
    await this.#authRequestStorage?.clear();
  }
}

function inAppReturnTo(value: string | null | undefined): string | undefined {
  return value === undefined || value === null
    ? undefined
    : safeReturnTo(value);
}

function withOrigin(urlStr: string, origin: string): string {
  const url = new URL(urlStr);
  return new URL(`${url.pathname}${url.search}${url.hash}`, origin).toString();
}

function isUseDpopNonceError(error: unknown): boolean {
  return isOAuth2Error(error) && error.extensions.error === "use_dpop_nonce";
}

function asksForDpopNonce(res: Response): boolean {
  return (
    res.status === 401 &&
    res.headers.has("DPoP-Nonce") &&
    reportsChallengeError(
      res.headers.get("WWW-Authenticate"),
      "DPoP",
      "use_dpop_nonce",
    )
  );
}

function expiresAtFrom(expiresIn: unknown, now: number): number | undefined {
  if (typeof expiresIn !== "number") return undefined;
  const expiresAt = now + expiresIn * 1000;
  return Number.isFinite(expiresAt) ? expiresAt : undefined;
}

function responseToBundle(response: TokenResponse, now: number): TokenBundle {
  return {
    accessToken: new Secret(response.access_token),
    tokenType: /^dpop$/i.test(response.token_type) ? "DPoP" : "Bearer",
    accessTokenExpiresAtMs: expiresAtFrom(response.expires_in, now),
    scope: response.scope,
    idToken: Secret.optional(
      (response as TokenResponse & { id_token?: string }).id_token,
    ),
  };
}

function metadataToEndpoints(
  meta: AuthorizationServerMetadata,
): Partial<AuthorizationServerEndpoints> {
  const out: Partial<AuthorizationServerEndpoints> = {};
  if (meta.authorization_endpoint) {
    out.authorization = meta.authorization_endpoint;
  }
  if (meta.token_endpoint) out.token = meta.token_endpoint;
  if (meta.revocation_endpoint) out.revocation = meta.revocation_endpoint;
  if (meta.introspection_endpoint) {
    out.introspection = meta.introspection_endpoint;
  }
  if (meta.device_authorization_endpoint) {
    out.deviceAuthorization = meta.device_authorization_endpoint;
  }
  if (meta.userinfo_endpoint) out.userInfo = meta.userinfo_endpoint;
  if (meta.end_session_endpoint) out.endSession = meta.end_session_endpoint;
  if (meta.jwks_uri) out.jwks = meta.jwks_uri;
  return out;
}

function authorizationResponseError(
  error: string,
  params: URLSearchParams,
): OAuth2Error {
  const description = params.get("error_description") ?? undefined;
  const ErrorClass = errorClassForCode(error);
  return markUpstream(
    new ErrorClass(description ?? "authorization error", {
      extensions: {
        error,
        error_description: description,
        error_uri: params.get("error_uri") ?? undefined,
      },
    }),
  );
}

function issuerAtOrigin(issuer: string, origin: string): string {
  return `${new URL(origin).origin}${issuer.slice(new URL(issuer).origin.length)}`;
}

function notSearchParams(): TypeError {
  return new TypeError(
    "expected the callback's URLSearchParams, e.g. new URL(location.href).searchParams",
  );
}

const MISSING_AUTH_REQUEST_STORAGE =
  "DirectClient requires options.authRequestStorage outside a browser to " +
  "start or complete a sign-in. Pass an AuthRequestStorage over storage " +
  "every instance shares, pass one to login() and " +
  "exchangeAuthorizationCode() for each call, or pass " +
  "MemoryAuthRequestStorage for a single process, tests and local " +
  "development.";

const MISSING_REFRESH_TOKEN_STORAGE =
  "DirectClient requires options.refreshTokenStorage outside a browser to " +
  "keep the refresh token a sign-in returns. Pass a RefreshTokenStorage " +
  "over storage that outlives the process, such as a database or the " +
  "operating system's keychain, or MemoryRefreshTokenStorage for a single " +
  "process, tests and local development. Client-credentials use needs " +
  "neither.";

function inBrowserDocument(): boolean {
  return typeof document !== "undefined";
}

function browserAuthRequestStorage(
  ttlMs: number,
  clock: Clock,
): AuthRequestStorage | undefined {
  if (!inBrowserDocument()) return undefined;
  return typeof sessionStorage !== "undefined"
    ? new SessionStorageAuthRequestStorage({ ttlMs, clock })
    : new MemoryAuthRequestStorage({ ttlMs, clock });
}

function browserRefreshTokenStorage(): RefreshTokenStorage | undefined {
  return inBrowserDocument() ? new MemoryRefreshTokenStorage() : undefined;
}

function assertUsableSecret(secret: Secret | undefined): void {
  if (secret === undefined) return;
  if (secret.isEmpty) {
    throw new TypeError(
      "`clientSecret` is an empty string — a confidential client cannot " +
        "authenticate with a blank secret. Omit the property for a public " +
        "client, or fix the value (a variable that resolved to blank is the " +
        "usual cause).",
    );
  }
  if (typeof document !== "undefined") {
    throw new Error(
      "refusing to construct a confidential DirectClient in a document " +
        "context: a `clientSecret` here ships to every visitor. Use a public " +
        "client (omit `clientSecret`; PKCE protects the code), or move the " +
        "exchange behind a BffClient.",
    );
  }
}

function assertIssuer(meta: Record<string, unknown>, issuer: string): void {
  const reported = meta.issuer;
  if (typeof reported !== "string" || reported.length === 0) {
    throw markUpstream(
      new ServerError(
        "the discovery document reported no `issuer` (RFC 8414 §3.3)",
      ),
    );
  }
  if (trimSlash(reported) !== trimSlash(issuer)) {
    throw markUpstream(
      new ServerError(
        `the discovery document reported issuer ` +
          `"${sanitizeProviderText(reported)}" but was fetched ` +
          `from "${issuer}" (RFC 8414 §3.3); refusing metadata that names ` +
          `another provider's endpoints`,
      ),
    );
  }
}

function trimSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

function isOAuth2ErrorCode(error: unknown, code: string): boolean {
  return isOAuth2Error(error) && error.extensions.error === code;
}

function pollDelay(ms: number, signal?: AbortSignal): Promise<void> {
  return delay(ms, { signal });
}

markClientErrors(DirectClient);
