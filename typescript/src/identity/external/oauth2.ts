/**
 * Generic plain-OAuth2 connector: fixed authorize/token endpoints, an optional
 * UserInfo endpoint, and a caller-supplied profile mapper. The connector for
 * providers that speak OAuth2 but publish no OpenID Connect discovery document
 * and issue no `id_token` — where {@link oidcProvider} does not apply and
 * hand-rolling a full {@link ExternalProvider} would be repetitive.
 *
 * @module
 */

import { Secret, type SecretInput } from "../../models/secret.ts";
import { defaultFetch } from "../../utils/_default-fetch.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import {
  assertAuthorizationParams,
  assertAuthorizationResponseIssuer,
  fetchWithBearer,
  isProviderUrl,
  readErrorBody,
  readProviderJson,
} from "./_shared.ts";
import {
  readExternalTokens,
  refreshExternalTokens,
  revokeOAuth2Token,
} from "./_connection.ts";
import { runTokenExchange } from "./_token-exchange.ts";
import {
  assertClientAuthMethod,
  clientAuthentication,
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

/** The token-endpoint response fields the mapper may read. */
export interface OAuth2TokenResult {
  /**
   * The bearer access token issued by the token endpoint. Call
   * `accessToken.expose()` for its text.
   */
  accessToken: Secret;
  /** The token endpoint's full JSON body, for provider-specific fields. */
  raw: Record<string, unknown>;
}

/** The normalized fields a {@link OAuth2ProfileMapper} returns. */
export interface OAuth2ProfileMapping {
  /** The provider's stable unique id for the user. Required and non-empty. */
  subject: string;
  /** The user's email, when the provider shared one. */
  email?: string;
  /**
   * `true` only when the provider positively asserted the email is verified.
   * Defaults to `false` — never auto-link on an unverified email.
   */
  emailVerified?: boolean;
  /** Display name, when shared. */
  name?: string;
  /** Given (first) name, when shared. */
  givenName?: string;
  /** Family (last) name, when shared. */
  familyName?: string;
  /** Avatar/profile picture URL, when shared. */
  picture?: string;
}

/**
 * Maps a provider's raw profile (the UserInfo body, or the token response when
 * no UserInfo endpoint is configured) to the normalized {@link ExternalProfile}
 * fields. Throw {@link ExternalAuthError} `provider_error` when a required field
 * (typically the subject) is absent.
 */
export type OAuth2ProfileMapper = (context: {
  /** The UserInfo JSON, or the token response body when no UserInfo endpoint. */
  profile: Record<string, unknown>;
  /** The token-endpoint result, for providers that carry claims in it. */
  tokens: OAuth2TokenResult;
}) => OAuth2ProfileMapping;

/** Options for {@link oauth2Provider}. */
export interface OAuth2ProviderOptions {
  /** Provider id used in {@link ExternalProfile.provider} and error messages. */
  id: string;
  /** Human-readable name for buttons and logs (e.g. `"Discord"`). */
  displayName: string;
  /** The provider's authorization endpoint (browser redirect target). */
  authorizationEndpoint: string;
  /** The provider's token endpoint (server-to-server code exchange). */
  tokenEndpoint: string;
  /**
   * The provider's UserInfo endpoint, called with the bearer token to build the
   * profile. Omit when the profile is carried in the token response itself.
   */
  userInfoEndpoint?: string;
  /**
   * The provider's token revocation endpoint (RFC 7009). Without it,
   * {@link ExternalConnectionProvider.revokeTokens} resolves `false`.
   */
  revocationEndpoint?: string;
  /** The client id registered with the provider. */
  clientId: string;
  /** The matching client secret, sent as {@link OAuth2ProviderOptions.tokenEndpointAuthMethod} says. */
  clientSecret: SecretInput;
  /**
   * Where the client id and secret travel at the token and revocation
   * endpoints: `client_secret_post` in the request body, or
   * `client_secret_basic` in an HTTP Basic `Authorization` header, which some
   * providers require and is then the only place they are sent.
   *
   * @default "client_secret_post"
   */
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
  /** Turns the raw profile into normalized fields. */
  mapProfile: OAuth2ProfileMapper;
  /** Scopes requested when the caller passes none. */
  defaultScopes: string[];
  /** Scopes override; falls back to `defaultScopes`. */
  scopes?: string[];
  /** Separator joining scopes in the authorize URL. Defaults to a space. */
  scopeSeparator?: string;
  /** Whether to run PKCE (S256). Defaults to `false`. */
  usesPkce?: boolean;
  /**
   * Extra fixed query params to add to the authorize URL (an `audience`, a
   * tenant hint). The protocol params always win: `response_type`,
   * `client_id`, `redirect_uri`, `scope`, `state`, the PKCE `code_challenge`
   * pair, and a `prompt` the flow passes are written after these, so a
   * same-named key here cannot replace the connector's CSRF `state` or
   * downgrade PKCE.
   */
  authorizationParams?: Record<string, string>;
  /**
   * The provider's issuer identifier, for the RFC 9207 check. When set, a
   * callback `iss` that is not exactly this value is refused before the code
   * is redeemed. Unset, the callback's `iss` is not checked.
   */
  issuer?: string;
  /**
   * Set `true` when the provider always sends `iss` in its authorization
   * responses (its metadata advertises
   * `authorization_response_iss_parameter_supported`), so a callback without
   * one is refused. Requires {@link OAuth2ProviderOptions.issuer}. Defaults to
   * `false`.
   */
  authorizationResponseIssParameterSupported?: boolean;
  /**
   * Fetch implementation for all provider traffic. Defaults to
   * `globalThis.fetch`. A wrapper must pass `init` through intact: its
   * `redirect` and `signal` carry the connector's redirect refusal and timeout.
   */
  fetch?: typeof fetch;
  /**
   * Time source for when a connection's tokens expire. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

/**
 * Creates a connector for a plain-OAuth2 provider from its fixed endpoints and
 * a profile mapper.
 *
 * The exchange posts `authorization_code` to `tokenEndpoint` with the client
 * credentials in the body, or in an HTTP Basic header when
 * `tokenEndpointAuthMethod` is `client_secret_basic`; the profile is read from
 * `userInfoEndpoint` with the bearer token when set, else from the token
 * response, and handed to `mapProfile`. Presets like {@link discordProvider}
 * are thin wrappers over this. With `issuer` set, the callback's `iss`
 * (RFC 9207) is checked before the exchange.
 *
 * @throws {ExternalAuthError} `configuration` when
 *   `authorizationResponseIssParameterSupported` is set without `issuer`, or
 *   `tokenEndpointAuthMethod` is not one the connector sends.
 *
 * @example
 * ```ts
 * const provider = oauth2Provider({
 *   id: "discord",
 *   displayName: "Discord",
 *   issuer: "https://discord.com",
 *   authorizationResponseIssParameterSupported: true,
 *   usesPkce: true,
 *   authorizationEndpoint: "https://discord.com/api/oauth2/authorize",
 *   tokenEndpoint: "https://discord.com/api/oauth2/token",
 *   userInfoEndpoint: "https://discord.com/api/users/@me",
 *   clientId,
 *   clientSecret,
 *   defaultScopes: ["identify", "email"],
 *   mapProfile: ({ profile }) => ({ subject: String(profile.id) }),
 * });
 * const flow = new ExternalAuthFlow({ provider });
 * ```
 */
export function oauth2Provider(
  options: OAuth2ProviderOptions,
): ExternalConnectionProvider {
  const id = options.id;
  const { issuer } = options;
  const issRequired =
    options.authorizationResponseIssParameterSupported === true;
  for (const [name, value] of [
    ["authorizationEndpoint", options.authorizationEndpoint],
    ["tokenEndpoint", options.tokenEndpoint],
    ["userInfoEndpoint", options.userInfoEndpoint],
    ["revocationEndpoint", options.revocationEndpoint],
    ["issuer", issuer],
  ] as const) {
    if (value !== undefined && !isProviderUrl(value)) {
      throw new ExternalAuthError(
        id,
        "configuration",
        `${name} must be an https URL without user information or a ` +
          `fragment, so the client secret and tokens never travel in ` +
          `cleartext. Only localhost, 127.0.0.1 and [::1] may use http, for ` +
          `development.`,
      );
    }
  }
  assertAuthorizationParams(id, [
    new URL(options.authorizationEndpoint).searchParams.keys(),
    Object.keys(options.authorizationParams ?? {}),
  ]);
  assertClientAuthMethod(id, options.tokenEndpointAuthMethod, true);
  if (issRequired && issuer === undefined) {
    throw new ExternalAuthError(
      id,
      "configuration",
      `authorizationResponseIssParameterSupported needs an issuer to ` +
        `compare the callback's "iss" with — set the provider's issuer ` +
        `identifier as "issuer".`,
    );
  }
  const fetchImpl: typeof fetch = (input, init) =>
    (options.fetch ?? defaultFetch)(input, init);
  const scopeSeparator = options.scopeSeparator ?? " ";
  const clientSecret = Secret.from(options.clientSecret);
  const clock = options.clock ?? systemClock;
  const clientAuth = () =>
    clientAuthentication(
      options.tokenEndpointAuthMethod ?? "client_secret_post",
      options.clientId,
      clientSecret,
    );

  async function exchangeCode(
    input: ExternalProfileInput,
  ): Promise<OAuth2TokenResult> {
    const { clientParams, ...authorization } = clientAuth();
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code: input.code,
      redirect_uri: input.redirectUri,
      ...clientParams,
    });
    if (input.codeVerifier) body.set("code_verifier", input.codeVerifier);

    const { value, raw } = await runTokenExchange({
      provider: id,
      displayName: options.displayName,
      endpoint: options.tokenEndpoint,
      body,
      ...authorization,
      requiredField: "access_token",
      fetch: fetchImpl,
      httpErrorHint:
        `Check that clientId/clientSecret and the redirect URI ` +
        `match the ${options.displayName} app registration, then try again.`,
      tokenErrorHint: oauth2TokenErrorHint,
    });
    return { accessToken: new Secret(value), raw };
  }

  async function fetchUserInfo(
    accessToken: Secret,
  ): Promise<Record<string, unknown>> {
    const source = `the ${options.displayName} profile endpoint`;
    const sent = [accessToken.expose(), clientSecret.expose()];
    const res = await fetchWithBearer(
      fetchImpl,
      {
        url: options.userInfoEndpoint!,
        accessToken,
        accept: "application/json",
      },
      id,
      source,
    );
    if (!res.ok) {
      const detail = await readErrorBody(res, sent);
      throw new ExternalAuthError(
        id,
        "provider_error",
        `profile endpoint responded with HTTP ${res.status}${detail}. The ` +
          `access token was issued but lacks profile access — ensure the ` +
          `identity scope is requested.`,
      );
    }
    return (await readProviderJson(res, id, source, sent)) as Record<
      string,
      unknown
    >;
  }

  async function connect(input: ExternalProfileInput): Promise<{
    profile: ExternalProfile;
    raw: Record<string, unknown>;
    requestedAtMs: number;
  }> {
    if (issuer !== undefined) {
      assertAuthorizationResponseIssuer({
        provider: id,
        iss: input.iss,
        issuer,
        required: issRequired,
      });
    } else if (input.iss !== undefined) {
      throw new ExternalAuthError(
        id,
        "invalid_callback",
        `the callback carries an "iss" (RFC 9207) but no issuer is ` +
          `configured to check it against — set the provider's issuer ` +
          `identifier as "issuer".`,
      );
    }
    const requestedAtMs = clock.now();
    const tokens = await exchangeCode(input);
    const profile = options.userInfoEndpoint
      ? await fetchUserInfo(tokens.accessToken)
      : tokens.raw;
    const mapped = options.mapProfile({ profile, tokens });
    if (typeof mapped.subject !== "string" || mapped.subject.length === 0) {
      throw new ExternalAuthError(
        id,
        "provider_error",
        `the ${options.displayName} profile is missing a stable subject id.`,
      );
    }
    const verified: ExternalProfile = {
      provider: id,
      subject: mapped.subject,
      email: mapped.email,
      emailVerified: mapped.emailVerified === true,
      name: mapped.name,
      givenName: mapped.givenName,
      familyName: mapped.familyName,
      picture: mapped.picture,
      raw: options.userInfoEndpoint ? profile : {},
    };
    return { profile: verified, raw: tokens.raw, requestedAtMs };
  }

  return {
    id,
    displayName: options.displayName,
    defaultScopes: options.scopes ?? options.defaultScopes,
    usesPkce: options.usesPkce ?? false,
    usesNonce: false,
    async buildAuthorizationUrl(
      input: ExternalAuthorizationUrlInput,
    ): Promise<string> {
      const url = new URL(options.authorizationEndpoint);
      for (const [key, value] of Object.entries(
        options.authorizationParams ?? {},
      )) {
        url.searchParams.set(key, value);
      }
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", options.clientId);
      url.searchParams.set("redirect_uri", input.redirectUri);
      url.searchParams.set("scope", input.scopes.join(scopeSeparator));
      url.searchParams.set("state", input.state);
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
      const { profile, raw, requestedAtMs } = await connect(input);
      return {
        profile,
        tokens: readExternalTokens(raw, {
          provider: id,
          requestedAtMs,
          scopeSeparator,
        }),
      };
    },
    async refreshTokens(refreshToken: Secret): Promise<ExternalTokens | null> {
      return await refreshExternalTokens({
        provider: id,
        displayName: options.displayName,
        endpoint: options.tokenEndpoint,
        fetch: fetchImpl,
        refreshToken,
        ...clientAuth(),
        requestedAtMs: clock.now(),
        scopeSeparator,
      });
    },
    async revokeTokens(
      tokens: Pick<ExternalTokens, "accessToken" | "refreshToken">,
    ): Promise<boolean> {
      if (options.revocationEndpoint === undefined) return false;
      await revokeOAuth2Token({
        provider: id,
        displayName: options.displayName,
        endpoint: options.revocationEndpoint,
        fetch: fetchImpl,
        tokens,
        ...clientAuth(),
      });
      return true;
    },
  };
}

function oauth2TokenErrorHint(error: string | undefined): string {
  if (error === "invalid_client" || error === "unauthorized_client") {
    return (
      `The provider rejected the client credentials — check clientId ` +
      `and clientSecret against the app registration.`
    );
  }
  if (error === "invalid_grant") {
    return (
      `The provider rejected the code — it expired, was already used, ` +
      `or the redirect URI does not match the registered one. Ask the user ` +
      `to start again.`
    );
  }
  if (error === "invalid_scope") {
    return (
      `The provider rejected the requested scopes — check the ` +
      `connector's scopes against what the app registration allows.`
    );
  }
  return (
    `The code may have expired or already been used — ask the user to ` +
    `start again.`
  );
}
