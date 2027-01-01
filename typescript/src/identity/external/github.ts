/**
 * GitHub connector: plain OAuth2 (GitHub is not an OIDC provider), with the
 * profile assembled from the REST API's `/user` and `/user/emails` endpoints.
 *
 * @module
 */

import { Secret, type SecretInput } from "../../models/secret.ts";
import { defaultFetch } from "../../utils/_default-fetch.ts";
import {
  assertAuthorizationResponseIssuer,
  fetchWithBearer,
  readProviderJson,
} from "./_shared.ts";
import { encodeBasicAuth } from "../../utils/basic-auth.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import {
  readExternalTokens,
  refreshExternalTokens,
  sendRevocation,
} from "./_connection.ts";
import { headerCredentials } from "./_client-auth.ts";
import { runTokenExchange } from "./_token-exchange.ts";
import { ExternalAuthError } from "./errors.ts";
import type {
  ExternalAuthorizationUrlInput,
  ExternalConnection,
  ExternalConnectionProvider,
  ExternalProfile,
  ExternalProfileInput,
  ExternalTokens,
} from "./provider.ts";

const GITHUB_ISSUER = "https://github.com";
const GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token";
const GITHUB_USER_URL = "https://api.github.com/user";
const GITHUB_EMAILS_URL = "https://api.github.com/user/emails";

/** Options for {@link githubProvider}. */
export interface GithubProviderOptions {
  /** Client ID of the GitHub OAuth App (or GitHub App). */
  clientId: string;
  /** The matching client secret. */
  clientSecret: SecretInput;
  /** Scopes requested by default. Defaults to `["read:user", "user:email"]`. */
  scopes?: string[];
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

interface GithubEmailEntry {
  email: string;
  primary: boolean;
  verified: boolean;
}

/**
 * Creates a GitHub connector with id `"github"`.
 *
 * GitHub speaks plain OAuth2 (no discovery, no id_token), so the connector
 * uses GitHub's fixed endpoints, binds each code to its sign-in attempt with
 * an S256 PKCE challenge, and builds the
 * profile from `GET /user` plus `GET /user/emails`: the primary email is used
 * (falling back to the first verified, then the first listed), and
 * `emailVerified` reflects GitHub's flag for whichever email was chosen. When
 * `/user/emails` is unavailable (e.g. the `user:email` scope was not granted),
 * the public profile email is used with `emailVerified: false`. The `/user`
 * payload (plus an `emails` array when fetched) is available on
 * {@link ExternalProfile.raw}.
 *
 * To keep a connection to someone's account, register a GitHub App with
 * expiring user tokens. Its permissions are set on the app, so its tokens name
 * no scopes, and each refresh ends the previous refresh token. An OAuth app's
 * token has no refresh token and does not expire on a schedule.
 * {@link ExternalConnectionProvider.revokeTokens} ends the one access token it
 * is given and leaves the person's other tokens for your app alone. GitHub
 * finds the token by its access token, so if that has expired, refresh first
 * and store the result before revoking; revoking an access token GitHub no
 * longer knows is a `provider_error` while a refresh token goes with it, since
 * that one may still work. GitHub does not say whether ending the access token
 * ends its refresh token, so delete both either way.
 *
 * @example
 * ```ts
 * const flow = new ExternalAuthFlow({
 *   provider: githubProvider({
 *     clientId: process.env.GITHUB_CLIENT_ID!,
 *     clientSecret: process.env.GITHUB_CLIENT_SECRET!,
 *   }),
 * });
 * ```
 */
export function githubProvider(
  options: GithubProviderOptions,
): ExternalConnectionProvider {
  const id = "github";
  const fetchImpl: typeof fetch = (input, init) =>
    (options.fetch ?? defaultFetch)(input, init);

  const clientSecret = Secret.from(options.clientSecret);
  const clock = options.clock ?? systemClock;

  async function exchangeCode(
    input: ExternalProfileInput,
  ): Promise<{ accessToken: Secret; raw: Record<string, unknown> }> {
    const { value, raw } = await runTokenExchange({
      provider: id,
      displayName: "GitHub",
      endpoint: GITHUB_TOKEN_URL,
      body: new URLSearchParams({
        client_id: options.clientId,
        client_secret: clientSecret.expose(),
        code: input.code,
        redirect_uri: input.redirectUri,
        ...(input.codeVerifier ? { code_verifier: input.codeVerifier } : {}),
      }),
      requiredField: "access_token",
      fetch: fetchImpl,
      httpErrorHint:
        `Check that clientId/clientSecret match the GitHub ` +
        `OAuth App and try again.`,
      tokenErrorHint: githubTokenErrorHint,
    });
    return { accessToken: new Secret(value), raw };
  }

  async function getJson(
    url: string,
    accessToken: Secret,
  ): Promise<unknown | null> {
    const res = await fetchWithBearer(
      fetchImpl,
      { url, accessToken, accept: "application/vnd.github+json" },
      id,
      url,
    );
    if (!res.ok) {
      await res.body?.cancel();
      return null;
    }
    return await readProviderJson(res, id, url, [
      accessToken.expose(),
      clientSecret.expose(),
    ]);
  }

  async function connect(input: ExternalProfileInput): Promise<{
    profile: ExternalProfile;
    raw: Record<string, unknown>;
    requestedAtMs: number;
  }> {
    assertAuthorizationResponseIssuer({
      provider: id,
      iss: input.iss,
      issuer: GITHUB_ISSUER,
      required: false,
    });
    const requestedAtMs = clock.now();
    const { accessToken, raw } = await exchangeCode(input);
    const user = (await getJson(GITHUB_USER_URL, accessToken)) as Record<
      string,
      unknown
    > | null;
    if (!user || user.id === undefined || user.id === null) {
      throw new ExternalAuthError(
        id,
        "provider_error",
        `could not load the user profile from ${GITHUB_USER_URL}. The ` +
          `access token was issued but lacks profile access — ensure the ` +
          `"read:user" scope is requested.`,
      );
    }
    const subject = githubUserId(user.id);
    if (subject === undefined) {
      throw new ExternalAuthError(
        id,
        "provider_error",
        `the GitHub profile's id is not a positive integer.`,
      );
    }
    const emailsRaw = await getJson(GITHUB_EMAILS_URL, accessToken);
    const emails = parseGithubEmails(emailsRaw);
    const chosen =
      emails?.find((entry) => entry.primary) ??
      emails?.find((entry) => entry.verified) ??
      emails?.[0];
    const publicEmail = typeof user.email === "string" ? user.email : undefined;
    const profile: ExternalProfile = {
      provider: id,
      subject,
      email: chosen?.email ?? publicEmail,
      emailVerified: chosen?.verified === true,
      name: typeof user.name === "string" ? user.name : undefined,
      picture:
        typeof user.avatar_url === "string" ? user.avatar_url : undefined,
      raw: Array.isArray(emailsRaw) ? { ...user, emails: emailsRaw } : user,
    };
    return { profile, raw, requestedAtMs };
  }

  async function refreshTokens(
    refreshToken: Secret,
  ): Promise<ExternalTokens | null> {
    return await refreshExternalTokens({
      provider: id,
      displayName: "GitHub",
      endpoint: GITHUB_TOKEN_URL,
      fetch: fetchImpl,
      refreshToken,
      clientParams: {
        client_id: options.clientId,
        client_secret: clientSecret.expose(),
      },
      endedCodes: ["bad_refresh_token"],
      requestedAtMs: clock.now(),
      scopeSeparator: ",",
    });
  }

  function readGithubTokens(
    raw: Record<string, unknown>,
    requestedAtMs: number,
  ): ExternalTokens {
    return readExternalTokens(raw, {
      provider: id,
      requestedAtMs,
      scopeSeparator: ",",
    });
  }

  return {
    id,
    displayName: "GitHub",
    defaultScopes: options.scopes ?? ["read:user", "user:email"],
    usesPkce: true,
    usesNonce: false,
    async buildAuthorizationUrl(input: ExternalAuthorizationUrlInput) {
      const url = new URL(GITHUB_AUTHORIZE_URL);
      url.searchParams.set("client_id", options.clientId);
      url.searchParams.set("redirect_uri", input.redirectUri);
      url.searchParams.set("scope", input.scopes.join(" "));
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
      return { profile, tokens: readGithubTokens(raw, requestedAtMs) };
    },
    refreshTokens,
    async revokeTokens(
      tokens: Pick<ExternalTokens, "accessToken" | "refreshToken">,
    ): Promise<boolean> {
      const authorization = encodeBasicAuth(
        options.clientId,
        clientSecret.expose(),
      );
      await sendRevocation({
        provider: id,
        displayName: "GitHub",
        endpoint: `https://api.github.com/applications/${encodeURIComponent(
          options.clientId,
        )}/token`,
        method: "DELETE",
        headers: {
          Authorization: authorization,
          Accept: "application/vnd.github+json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ access_token: tokens.accessToken.expose() }),
        credentials: [
          tokens.accessToken.expose(),
          ...headerCredentials(authorization),
        ],
        notFoundMeansEnded: tokens.refreshToken === undefined,
        fetch: fetchImpl,
      });
      return true;
    },
  };
}

const MAX_GITHUB_USER_ID = 18_446_744_073_709_551_615n;

function githubUserId(value: unknown): string | undefined {
  const text =
    typeof value === "number" && Number.isSafeInteger(value)
      ? String(value)
      : typeof value === "string"
        ? value
        : undefined;
  return text !== undefined &&
    /^[1-9][0-9]{0,19}$/.test(text) &&
    BigInt(text) <= MAX_GITHUB_USER_ID
    ? text
    : undefined;
}

function parseGithubEmails(raw: unknown): GithubEmailEntry[] | null {
  if (!Array.isArray(raw)) return null;
  const entries: GithubEmailEntry[] = [];
  for (const entry of raw) {
    if (typeof entry !== "object" || entry === null) continue;
    const { email, primary, verified } = entry as Record<string, unknown>;
    if (typeof email !== "string" || email.length === 0) continue;
    entries.push({
      email,
      primary: primary === true,
      verified: verified === true,
    });
  }
  return entries;
}

function githubTokenErrorHint(error: string | undefined): string {
  if (error === "incorrect_client_credentials") {
    return (
      `Check clientId/clientSecret against the GitHub OAuth App ` + `settings.`
    );
  }
  if (error === "redirect_uri_mismatch") {
    return (
      `The redirectUri must exactly match the "Authorization callback ` +
      `URL" configured on the GitHub OAuth App.`
    );
  }
  if (error === "bad_verification_code") {
    return (
      `The code expired or was already used — ask the user to start ` +
      `signing in again.`
    );
  }
  return (
    `See https://docs.github.com/apps/oauth-apps for the error's ` + `meaning.`
  );
}
