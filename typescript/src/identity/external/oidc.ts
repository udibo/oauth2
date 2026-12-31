/**
 * Generic OpenID Connect connector: discovery-driven endpoints, PKCE + nonce,
 * profile from id_token claims merged with the UserInfo response.
 *
 * @module
 */

import { Secret, type SecretInput } from "../../models/secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import {
  DirectClient,
  type DirectClientOptions,
} from "../../client/direct-client.ts";
import { ID_TOKEN_VERIFIED_BY_CALLER } from "../../client/_id-token.ts";
import type { DiscoveryCache } from "../../client/discovery-cache.ts";
import { MemoryAuthRequestStorage } from "../../client/storage.ts";
import { isOAuth2Error } from "../../errors.ts";
import type { AuthorizationServerMetadata } from "../../models/responses.ts";
import type { TokenResponse } from "../../models/token.ts";
import {
  defaultFetch,
  packageDeadlineSignal,
} from "../../utils/_default-fetch.ts";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import {
  assertAuthorizationParams,
  assertAuthorizationResponseIssuer,
  assertIdTokenClaims,
  type AzpPolicy,
  describeError,
  redactSent,
  idTokenClockTolerance,
  isProviderUrl,
  PROVIDER_REQUEST_TIMEOUT_MS,
  readProviderText,
  stripTrailingSlash,
} from "./_shared.ts";
import {
  readExternalTokens,
  refreshExternalTokens,
  revokeOAuth2Token,
} from "./_connection.ts";
import { assertAccessTokenHash, providerKeySet } from "./_id-token-keys.ts";
import {
  assertClientAuthMethod,
  clientAuthentication,
  headerCredentials,
} from "./_client-auth.ts";
import { ExternalAuthError } from "./errors.ts";
import type {
  ExternalAuthorizationUrlInput,
  ExternalConnection,
  ExternalConnectionProvider,
  ExternalProfile,
  ExternalProfileInput,
  ExternalTokens,
} from "./provider.ts";

/** Options for {@link oidcProvider}. */
export interface OidcProviderOptions {
  /** Provider id used in profiles and error messages. Defaults to `"oidc"`. */
  id?: string;
  /** Human-readable name for buttons and logs. Defaults to `"OpenID Connect"`. */
  displayName?: string;
  /**
   * The provider's issuer URL. Endpoints are resolved on first use from
   * `${issuer}/.well-known/oauth-authorization-server` (RFC 8414), falling
   * back to `${issuer}/.well-known/openid-configuration`, and cached. Must be
   * `https` (plain `http` only for `localhost`, `127.0.0.1`, or `[::1]`), as
   * must every endpoint the discovery document advertises.
   */
  issuer: string;
  /** The client id registered with the provider. */
  clientId: string;
  /**
   * The client secret, for providers that registered this app as a
   * confidential client (sent as
   * {@link OidcProviderOptions.tokenEndpointAuthMethod} says). Omit for public
   * clients — PKCE is always used either way.
   */
  clientSecret?: SecretInput;
  /**
   * Where the client id and secret travel at the token and revocation
   * endpoints: `client_secret_basic` in an HTTP Basic `Authorization` header,
   * or `client_secret_post` in the request body, for a provider whose
   * discovery document lists only that. Needs a `clientSecret`.
   *
   * @default "client_secret_basic"
   */
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
  /** Scopes requested by default. Defaults to `["openid", "email", "profile"]`. */
  scopes?: string[];
  /**
   * Extra fixed query params for the authorization URL, such as Google's
   * `access_type`. The params the connector sends itself always win.
   */
  authorizationParams?: Record<string, string>;
  /**
   * How the id_token's `azp` claim is checked. Defaults to `"conditional"`
   * (OpenID Connect Core §3.1.3.7). Set `"ignore"` only for a provider that
   * reports a different authorized party than the client doing the exchange —
   * see {@link AzpPolicy}.
   */
  azp?: AzpPolicy;
  /**
   * Clock tolerance, in seconds, for the id_token's `exp`, `nbf` and `iat`
   * claims. Defaults to 120.
   */
  clockToleranceSeconds?: number;
  /**
   * Fetch implementation for all provider traffic. Defaults to
   * `globalThis.fetch`. A wrapper must pass `init` through intact: its
   * `redirect` and `signal` carry the connector's redirect refusal and timeout.
   */
  fetch?: typeof fetch;
  /**
   * Cache the discovery document is read from and written to, shared with any
   * other connector given the same instance. Supply one when the connector is
   * rebuilt per request (a server resolving provider config from a database),
   * or discovery is re-fetched on every sign-in leg. `MemoryDiscoveryCache`
   * from `@udibo/oauth2/client` is the ready-made implementation.
   */
  discoveryCache?: DiscoveryCache;
  /** Time source for id_token expiry and the discovery cache. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * Creates a connector for any spec-compliant OpenID Connect provider.
 *
 * The exchange reuses the package's `DirectClient` (discovery caching with
 * both well-known paths, RFC 6749 error mapping) with PKCE always on, and
 * authenticates the client as `tokenEndpointAuthMethod` says. The profile is built from the id_token claims, merged with the
 * UserInfo response when the provider advertises a `userinfo_endpoint`.
 * UserInfo values override id_token claims of the same name, except the
 * id_token's protocol claims (`iss`, `sub`, `aud`, `nonce`, times, hashes,
 * `jti`, `cnf` and the rest of rule `external-userinfo-merge` in
 * `spec/identity.yaml`); members named `__proto__`, `constructor` or
 * `prototype` are dropped. `email`
 * and `email_verified` come from one source as a pair: when UserInfo gives a
 * different address, the profile uses it and it is verified only if UserInfo
 * itself says `email_verified: true`. When UserInfo repeats the id_token's
 * address, its own `email_verified` wins if it has one, and otherwise the
 * signed id_token's flag stands. A missing or empty UserInfo address leaves
 * the id_token's pair. A UserInfo
 * response whose `sub` differs from the id_token `sub` (OIDC Core §5.3.2)
 * refuses the sign-in with `provider_error`; an unreachable or failing
 * UserInfo endpoint is non-fatal, and the profile then comes from the
 * id_token claims alone.
 *
 * **Authorization response issuer:** before the code is redeemed, a callback
 * `iss` (RFC 9207) that is not exactly the discovered issuer is refused, and
 * so is a missing `iss` when the discovery document advertises
 * `authorization_response_iss_parameter_supported: true`. A provider that
 * does not advertise it may leave `iss` out.
 *
 * **id_token validation:** the signature is verified against the provider's
 * published JWKS (the discovered `jwks_uri`, cached for an hour; an unknown
 * `kid` refetches it at most once every 30 seconds). Only ES256 and RS256 are
 * accepted, an unsecured (`alg: "none"`) token is refused, and a JWKS that
 * cannot be fetched refuses the sign-in. Then `iss`, `aud`, `azp` (when the
 * token has multiple audiences or an `azp` claim, unless `azp: "ignore"` is
 * configured), `exp`, `nbf`, `iat` and `nonce` are checked per OpenID Connect
 * Core §3.1.3.7, with {@link OidcProviderOptions.clockToleranceSeconds} of
 * tolerance on the times, and `at_hash`, when present, must match the access
 * token (§3.1.3.8). `acr` and `auth_time` are not checked.
 *
 * @throws {ExternalAuthError} `configuration` when `issuer` is not an absolute
 *   `https` URL (see {@link OidcProviderOptions.issuer}), or
 *   `clockToleranceSeconds` is negative or not finite, or
 *   `authorizationParams` sets a credential or binding the connector owns, or
 *   `tokenEndpointAuthMethod` is not one the connector sends or is set without
 *   a `clientSecret`.
 *
 * @example
 * ```ts
 * const provider = oidcProvider({
 *   id: "acme",
 *   displayName: "Acme SSO",
 *   issuer: "https://sso.acme.example",
 *   clientId: "my-app",
 *   clientSecret: process.env.ACME_CLIENT_SECRET!,
 * });
 * const flow = new ExternalAuthFlow({ provider });
 * ```
 */
export function oidcProvider(
  options: OidcProviderOptions,
): ExternalConnectionProvider {
  const id = options.id ?? "oidc";
  assertSecureIssuer(id, options.issuer);
  assertAuthorizationParams(
    id,
    [Object.keys(options.authorizationParams ?? {})],
    ["request", "request_uri"],
  );
  const leewaySeconds = idTokenClockTolerance(
    id,
    options.clockToleranceSeconds,
  );
  const displayName = options.displayName ?? "OpenID Connect";
  const defaultScopes = options.scopes ?? ["openid", "email", "profile"];
  const fetchImpl: typeof fetch = (input, init) => {
    assertSecureIssuer(
      id,
      input instanceof Request ? input.url : String(input),
    );
    return (options.fetch ?? defaultFetch)(input, {
      ...init,
      redirect: "error",
    });
  };
  const clock = options.clock ?? systemClock;
  assertClientAuthMethod(
    id,
    options.tokenEndpointAuthMethod,
    options.clientSecret !== undefined,
  );
  const authRequestStorage = new MemoryAuthRequestStorage({ clock });
  const client = new DirectClient({
    clock,
    clientId: options.clientId,
    ...(options.clientSecret === undefined
      ? {}
      : { clientSecret: options.clientSecret }),
    ...(options.tokenEndpointAuthMethod === undefined
      ? {}
      : { tokenEndpointAuthMethod: options.tokenEndpointAuthMethod }),
    issuer: options.issuer,
    fetch: fetchImpl,
    authRequestStorage,
    discoveryCache: options.discoveryCache,
    [ID_TOKEN_VERIFIED_BY_CALLER]: true,
  } as DirectClientOptions);

  async function discover(): Promise<AuthorizationServerMetadata> {
    let meta: AuthorizationServerMetadata;
    try {
      meta = await client.discover();
    } catch (error) {
      throw new ExternalAuthError(
        id,
        "configuration",
        `OIDC discovery failed for issuer "${options.issuer}" ` +
          `(${describeError(error)}). Check that the issuer URL is correct ` +
          `and serves "${wellKnownUrl(options.issuer)}".`,
        { cause: error },
      );
    }
    if (normalizeIssuer(meta.issuer) !== normalizeIssuer(options.issuer)) {
      throw new ExternalAuthError(
        id,
        "configuration",
        `discovery document "issuer" is "${String(
          meta.issuer,
        )}" but the configured issuer is "${options.issuer}" — OpenID Connect ` +
          `Discovery §4.3 / RFC 8414 §3.3 require them to be identical. The ` +
          `configured issuer likely points at a proxy or the wrong tenant.`,
      );
    }
    for (const endpoint of [
      meta.authorization_endpoint,
      meta.token_endpoint,
      meta.userinfo_endpoint,
      meta.jwks_uri,
    ]) {
      if (endpoint !== undefined) assertSecureIssuer(id, endpoint);
    }
    return meta;
  }

  async function exchangeCode(
    input: ExternalProfileInput,
  ): Promise<TokenResponse> {
    const exchangeKey = crypto.randomUUID();
    await authRequestStorage.set(exchangeKey, {
      codeVerifier: new Secret(input.codeVerifier ?? ""),
      createdAtMs: clock.now(),
    });
    try {
      const { raw } = await client.exchangeAuthorizationCode(
        input.code,
        exchangeKey,
        { redirectUri: input.redirectUri },
      );
      return raw;
    } catch (error) {
      const described = describeError(error, (text) =>
        redactSent(text, [
          clientSecret?.expose(),
          ...headerCredentials(clientAuth().authorization),
          input.code,
          input.codeVerifier,
        ]),
      );
      throw new ExternalAuthError(
        id,
        "provider_error",
        `token exchange failed (${described}). ` + tokenExchangeHint(error),
        // The cause quotes the provider's answer as it came.
        described === describeError(error) ? { cause: error } : undefined,
      );
    }
  }

  const keySet = providerKeySet({
    provider: id,
    label: `issuer "${options.issuer}"`,
    fetch: fetchImpl,
    clock,
    jwksUri: async () => {
      const meta = await discover();
      if (typeof meta.jwks_uri !== "string") {
        throw new ExternalAuthError(
          id,
          "configuration",
          `issuer "${options.issuer}" metadata does not advertise a ` +
            `jwks_uri, so its id_token signatures cannot be verified.`,
        );
      }
      return meta.jwks_uri;
    },
  });

  async function decodeAndValidateIdToken(
    response: TokenResponse,
    meta: AuthorizationServerMetadata,
    expectedNonce: string | undefined,
  ): Promise<Record<string, unknown>> {
    const idToken = response.id_token;
    if (!idToken) {
      throw new ExternalAuthError(
        id,
        "provider_error",
        `token response contained no id_token. Ensure the "openid" scope ` +
          `is requested and that issuer "${options.issuer}" is an OpenID ` +
          `Connect provider (for plain OAuth2 providers, implement ` +
          `ExternalProvider directly).`,
      );
    }
    const { claims } = await keySet.verify(idToken);
    assertIdTokenClaims({
      provider: id,
      claims,
      issuer: meta.issuer,
      clientId: options.clientId,
      expectedNonce,
      azp: options.azp,
      now: clock.now(),
      leewaySeconds,
    });
    await assertAccessTokenHash(id, claims, response.access_token);
    return claims;
  }

  async function fetchUserInfoClaims(
    meta: AuthorizationServerMetadata,
    accessToken: string,
    idTokenSub: unknown,
  ): Promise<Record<string, unknown> | null> {
    if (!meta.userinfo_endpoint) return null;
    let userInfo: Record<string, unknown>;
    try {
      const res = await fetchImpl(meta.userinfo_endpoint, {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: "application/json",
        },
        signal: packageDeadlineSignal(
          AbortSignal.timeout(PROVIDER_REQUEST_TIMEOUT_MS),
        ),
      });
      if (!res.ok) {
        await res.body?.cancel();
        return null;
      }
      const info = JSON.parse(
        await readProviderText(res, id, "the UserInfo endpoint"),
      ) as unknown;
      if (typeof info !== "object" || info === null || Array.isArray(info))
        return null;
      userInfo = info as Record<string, unknown>;
    } catch {
      return null;
    }
    if (userInfo.sub !== idTokenSub) {
      throw new ExternalAuthError(
        id,
        "provider_error",
        `the UserInfo response's "sub" does not match the id_token's — the ` +
          `provider described another user (OpenID Connect Core §5.3.2).`,
      );
    }
    return userInfo;
  }

  const clientSecret =
    options.clientSecret === undefined
      ? undefined
      : Secret.from(options.clientSecret);
  const clientAuth = () =>
    clientAuthentication(
      options.tokenEndpointAuthMethod ?? "client_secret_basic",
      options.clientId,
      clientSecret,
    );

  async function connect(input: ExternalProfileInput): Promise<{
    profile: ExternalProfile;
    response: TokenResponse;
    requestedAtMs: number;
  }> {
    const meta = await discover();
    assertAuthorizationResponseIssuer({
      provider: id,
      iss: input.iss,
      issuer: meta.issuer,
      required: meta.authorization_response_iss_parameter_supported === true,
    });
    const requestedAtMs = clock.now();
    const response = await exchangeCode(input);
    const claims = await decodeAndValidateIdToken(response, meta, input.nonce);
    const userInfo = await fetchUserInfoClaims(
      meta,
      response.access_token,
      claims.sub,
    );
    const profile = profileFromOidcClaims(id, mergeUserInfo(claims, userInfo));
    return { profile, response, requestedAtMs };
  }

  return {
    id,
    displayName,
    defaultScopes,
    usesPkce: true,
    usesNonce: true,
    async buildAuthorizationUrl(
      input: ExternalAuthorizationUrlInput,
    ): Promise<string> {
      const meta = await discover();
      if (!meta.authorization_endpoint) {
        throw new ExternalAuthError(
          id,
          "configuration",
          `issuer "${options.issuer}" metadata does not advertise an ` +
            `authorization_endpoint — it cannot drive a browser sign-in.`,
        );
      }
      const url = new URL(meta.authorization_endpoint);
      for (const [key, value] of Object.entries(
        options.authorizationParams ?? {},
      )) {
        url.searchParams.set(key, value);
      }
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", options.clientId);
      url.searchParams.set("redirect_uri", input.redirectUri);
      url.searchParams.set("scope", input.scopes.join(" "));
      url.searchParams.set("state", input.state);
      if (input.nonce) url.searchParams.set("nonce", input.nonce);
      if (input.codeVerifier) {
        url.searchParams.set(
          "code_challenge",
          await generateCodeChallenge(input.codeVerifier),
        );
        url.searchParams.set("code_challenge_method", "S256");
      }
      if (input.prompt) url.searchParams.set("prompt", input.prompt);
      return url.toString();
    },
    async fetchProfile(input: ExternalProfileInput): Promise<ExternalProfile> {
      return (await connect(input)).profile;
    },
    async fetchConnection(
      input: ExternalProfileInput,
    ): Promise<ExternalConnection> {
      const { profile, response, requestedAtMs } = await connect(input);
      return {
        profile,
        tokens: readExternalTokens(
          response as unknown as Record<string, unknown>,
          { provider: id, requestedAtMs },
        ),
      };
    },
    async refreshTokens(refreshToken: Secret): Promise<ExternalTokens | null> {
      const meta = await discover();
      if (!meta.token_endpoint) {
        throw new ExternalAuthError(
          id,
          "configuration",
          `issuer "${options.issuer}" metadata does not advertise a ` +
            `token_endpoint.`,
        );
      }
      return await refreshExternalTokens({
        provider: id,
        displayName,
        endpoint: meta.token_endpoint,
        fetch: fetchImpl,
        refreshToken,
        requestedAtMs: clock.now(),
        ...clientAuth(),
      });
    },
    async revokeTokens(
      tokens: Pick<ExternalTokens, "accessToken" | "refreshToken">,
    ): Promise<boolean> {
      const meta = await discover();
      if (!meta.revocation_endpoint) return false;
      await revokeOAuth2Token({
        provider: id,
        displayName,
        endpoint: meta.revocation_endpoint,
        fetch: fetchImpl,
        tokens,
        ...clientAuth(),
      });
      return true;
    },
  };
}

// The id_token's verified protocol claims stay authoritative over UserInfo.
const ID_TOKEN_CLAIMS = [
  "iss",
  "aud",
  "azp",
  "exp",
  "iat",
  "nbf",
  "nonce",
  "sub",
  "at_hash",
  "auth_time",
  "acr",
  "amr",
  "sid",
  "events",
  "c_hash",
  "s_hash",
  "jti",
  "cnf",
  "sub_jwk",
];

/** Member names UserInfo may not add to the profile's `raw` claims. */
const PROTOTYPE_KEYS = ["__proto__", "constructor", "prototype"];

/**
 * Merges UserInfo claims over the id_token's. `email` and `email_verified`
 * travel as a pair (`external-email-pairing` in `spec/identity.yaml`).
 */
function mergeUserInfo(
  claims: Record<string, unknown>,
  userInfo: Record<string, unknown> | null,
): Record<string, unknown> {
  if (!userInfo) return claims;
  const extra = Object.fromEntries(
    Object.entries(userInfo).filter(
      ([key]) =>
        !ID_TOKEN_CLAIMS.includes(key) &&
        !PROTOTYPE_KEYS.includes(key) &&
        key !== "email" &&
        key !== "email_verified",
    ),
  );
  const merged = { ...claims, ...extra };
  if (typeof userInfo.email === "string" && userInfo.email !== "") {
    if (userInfo.email_verified !== undefined) {
      merged.email_verified = userInfo.email_verified;
    } else if (userInfo.email !== claims.email) {
      delete merged.email_verified;
    }
    merged.email = userInfo.email;
  }
  return merged;
}

function profileFromOidcClaims(
  provider: string,
  claims: Record<string, unknown>,
): ExternalProfile {
  const subject = claims.sub;
  if (typeof subject !== "string" || subject.length === 0) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `id_token is missing the required "sub" claim.`,
    );
  }
  return {
    provider,
    subject,
    email: asString(claims.email),
    emailVerified: claims.email_verified === true,
    name: asString(claims.name),
    givenName: asString(claims.given_name),
    familyName: asString(claims.family_name),
    picture: asString(claims.picture),
    raw: claims,
  };
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function wellKnownUrl(issuer: string): string {
  return `${stripTrailingSlash(issuer)}/.well-known/openid-configuration`;
}

function normalizeIssuer(value: unknown): string {
  return stripTrailingSlash(typeof value === "string" ? value : "");
}

function assertSecureIssuer(id: string, issuer: string): void {
  if (!URL.canParse(issuer)) {
    throw new ExternalAuthError(
      id,
      "configuration",
      `issuer "${issuer}" is not a valid absolute URL.`,
    );
  }
  if (!isProviderUrl(issuer)) {
    throw new ExternalAuthError(
      id,
      "configuration",
      `issuer "${issuer}" must use https, without user information or a ` +
        `fragment — this connector trusts the id_token because it arrives ` +
        `directly from the token endpoint over TLS, so a non-TLS issuer ` +
        `removes that guarantee. Only localhost, 127.0.0.1 and [::1] may use ` +
        `http, for development.`,
    );
  }
}

function tokenExchangeHint(error: unknown): string {
  const code = isOAuth2Error(error) ? error.extensions.error : undefined;
  if (code === "invalid_client") {
    return (
      `The provider rejected the client credentials — check clientId ` +
      `and clientSecret against the provider's app registration.`
    );
  }
  if (code === "invalid_grant") {
    return (
      `The provider rejected the code — most often the redirectUri ` +
      `does not exactly match the URI registered with the provider, or the ` +
      `code expired or was already used.`
    );
  }
  return (
    `Check the provider's app registration (client credentials and ` +
    `redirect URI) if this persists.`
  );
}
