/**
 * What the connectors that can hold a connection share: reading a token
 * response into {@link ExternalTokens}, refreshing them and revoking them. Not
 * part of the public API.
 *
 * @module
 */

import { isJsonObject, safeParse } from "../../client/_http.ts";
import { Secret } from "../../models/secret.ts";
import { packageDeadlineSignal } from "../../utils/_default-fetch.ts";
import { readBoundedBody } from "../../utils/_body.ts";
import {
  causeWithout,
  describeWithout,
  MAX_PROVIDER_RESPONSE_BYTES,
  PROVIDER_REQUEST_TIMEOUT_MS,
  redactSent,
  sanitizeProviderText,
} from "./_shared.ts";
import {
  runTokenExchange,
  type TokenExchangeInput,
} from "./_token-exchange.ts";
import { headerCredentials } from "./_client-auth.ts";
import { ExternalAuthError } from "./errors.ts";
import type { ExternalTokens } from "./provider.ts";

/** How {@link readExternalTokens} reads one provider's token response. */
export interface ReadExternalTokensOptions {
  /** Provider id carried on every thrown {@link ExternalAuthError}. */
  provider: string;
  /** When the request was sent, in epoch milliseconds. Lifetimes count from it. */
  requestedAtMs: number;
  /** What separates the response's scopes. Defaults to spaces. */
  scopeSeparator?: string;
}

/**
 * Reads a token response's tokens, lifetimes and granted scopes.
 *
 * @throws {ExternalAuthError} `provider_error` when there is no access token,
 *   or the token is not a bearer token.
 */
export function readExternalTokens(
  raw: Record<string, unknown>,
  options: ReadExternalTokensOptions,
): ExternalTokens {
  const fail = (message: string) =>
    new ExternalAuthError(options.provider, "provider_error", message);
  const accessToken = nonEmptyString(raw.access_token);
  if (accessToken === undefined) {
    throw fail(`the token response contained no access_token.`);
  }
  if (
    raw.token_type !== undefined &&
    !(
      typeof raw.token_type === "string" &&
      raw.token_type.toLowerCase() === "bearer"
    )
  ) {
    throw fail(
      `the token response's token_type is not "Bearer", and only bearer ` +
        `tokens can be used without a key this connector does not hold.`,
    );
  }
  const refreshToken = nonEmptyString(raw.refresh_token);
  const accessTokenExpiresAtMs = expiryOf(
    raw.expires_in,
    options.requestedAtMs,
  );
  const refreshTokenExpiresAtMs = expiryOf(
    raw.refresh_token_expires_in,
    options.requestedAtMs,
  );
  return {
    accessToken: new Secret(accessToken),
    ...(refreshToken === undefined
      ? {}
      : { refreshToken: new Secret(refreshToken) }),
    ...(accessTokenExpiresAtMs === undefined ? {} : { accessTokenExpiresAtMs }),
    ...(refreshTokenExpiresAtMs === undefined
      ? {}
      : { refreshTokenExpiresAtMs }),
    ...(typeof raw.scope === "string"
      ? { scopes: splitScopes(raw.scope, options.scopeSeparator ?? " ") }
      : {}),
  };
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

function expiryOf(value: unknown, requestedAtMs: number): number | undefined {
  const seconds =
    typeof value === "string" && /^[0-9]+$/.test(value) ? Number(value) : value;
  if (typeof seconds !== "number" || !(seconds >= 0)) return undefined;
  const expiresAtMs = requestedAtMs + Math.floor(seconds * 1000);
  return Number.isSafeInteger(expiresAtMs) ? expiresAtMs : undefined;
}

function splitScopes(scope: string, separator: string): string[] {
  return scope
    .split(separator)
    .map((part) => part.trim())
    .filter((part) => part !== "");
}

/** The request {@link refreshExternalTokens} sends, and how to read its answer. */
export interface RefreshExternalTokensInput
  extends
    Pick<
      TokenExchangeInput,
      "provider" | "displayName" | "endpoint" | "fetch" | "authorization"
    >,
    Omit<ReadExternalTokensOptions, "provider"> {
  /** The refresh token to send. */
  refreshToken: Secret;
  /** Client authentication for the body; omit what `authorization` carries. */
  clientParams: Record<string, string>;
  /** Codes besides `invalid_grant` that mean the refresh token has ended. */
  endedCodes?: readonly string[];
}

const CLIENT_REFUSED_CODES = [
  "invalid_client",
  "unauthorized_client",
  "incorrect_client_credentials",
  "deleted_client",
];

/**
 * Redeems a refresh token. `null` only when the provider itself said, in an
 * answer below HTTP 500, that the refresh token no longer works.
 *
 * @throws {ExternalAuthError} `configuration` when the provider refuses the
 *   client's credentials, `provider_error` for every other failure, after
 *   which the refresh token may still work.
 */
export async function refreshExternalTokens(
  input: RefreshExternalTokensInput,
): Promise<ExternalTokens | null> {
  const { provider, displayName } = input;
  let reported: { code: string; status: number } | undefined;
  try {
    const { raw } = await runTokenExchange({
      provider,
      displayName,
      endpoint: input.endpoint,
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: input.refreshToken.expose(),
        ...input.clientParams,
      }),
      requiredField: "access_token",
      fetch: input.fetch,
      ...(input.authorization === undefined
        ? {}
        : { authorization: input.authorization }),
      onReportedError: (code, status) => {
        reported = { code, status };
      },
      httpErrorHint: `The refresh token may still work. Try again later.`,
      tokenErrorHint: (code) =>
        code !== undefined && CLIENT_REFUSED_CODES.includes(code)
          ? `The provider rejected the client credentials — check them ` +
            `against the ${displayName} app registration.`
          : `The provider did not refresh the token.`,
    });
    return readExternalTokens(raw, input);
  } catch (error) {
    if (
      !reported ||
      reported.status >= 500 ||
      !(error instanceof ExternalAuthError)
    ) {
      throw error;
    }
    const ended = ["invalid_grant", ...(input.endedCodes ?? [])];
    if (ended.includes(reported.code)) return null;
    if (CLIENT_REFUSED_CODES.includes(reported.code)) {
      throw new ExternalAuthError(
        provider,
        "configuration",
        error.message.slice(`[${provider}] `.length),
        { cause: error },
      );
    }
    throw error;
  }
}

/** The request {@link sendRevocation} sends. */
export interface RevocationRequest {
  /** Provider id carried on every thrown {@link ExternalAuthError}. */
  provider: string;
  /** Human-readable provider name used in the error messages. */
  displayName: string;
  /** Where to send it. */
  endpoint: string;
  /** The HTTP method. */
  method: "POST" | "DELETE";
  /** Headers besides `Accept`. */
  headers: Record<string, string>;
  /** The request body. */
  body: string;
  /** Credentials the request carries, kept out of error messages. */
  credentials: (string | undefined)[];
  /** Whether HTTP 404 means the token had already ended. */
  notFoundMeansEnded?: boolean;
  /** Fetch implementation. */
  fetch: typeof fetch;
}

/**
 * Asks a provider to end a token (RFC 7009, or a provider's own form of it).
 * Resolves when the provider confirms it, or answers `invalid_token`, which
 * Google sends for a token that has already ended.
 *
 * @throws {ExternalAuthError} `configuration` when the provider refuses the
 *   client's credentials, `provider_error` when the token may still work.
 */
export async function sendRevocation(
  request: RevocationRequest,
): Promise<void> {
  const { provider, displayName } = request;
  let res: Response;
  try {
    res = await request.fetch(request.endpoint, {
      method: request.method,
      headers: { Accept: "application/json", ...request.headers },
      body: request.body,
      redirect: "error",
      signal: packageDeadlineSignal(
        AbortSignal.timeout(PROVIDER_REQUEST_TIMEOUT_MS),
      ),
    });
  } catch (error) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `could not reach the ${displayName} revocation endpoint ` +
        `(${describeWithout(error, request.credentials)}). ` +
        `The token may still work. Try again.`,
      causeWithout(error, request.credentials),
    );
  }
  const body = safeParse(await bodyText(res));
  const [code = "", description = ""] = isJsonObject(body)
    ? [body.error, body.error_description ?? body.message].map((value) =>
        typeof value === "string" ? value : "",
      )
    : [];
  if (res.ok && !code) return;
  if (res.status < 500 && code === "invalid_token" && res.status !== 401) {
    return;
  }
  if (res.status === 404 && request.notFoundMeansEnded) return;
  const refusedClient =
    res.status === 401 ||
    (res.status < 500 && CLIENT_REFUSED_CODES.includes(code));
  const detail = [code, description]
    .map((text) => sanitizeProviderText(redactSent(text, request.credentials)))
    .filter(Boolean)
    .join(": ");
  throw new ExternalAuthError(
    provider,
    refusedClient ? "configuration" : "provider_error",
    `revocation endpoint responded with HTTP ${res.status}` +
      `${detail ? `: ${detail}` : ""}. The token may still work. ` +
      (refusedClient
        ? `Check the client credentials against the ${displayName} app ` +
          `registration.`
        : `Try again.`),
  );
}

async function bodyText(res: Response): Promise<string> {
  try {
    const bytes = await readBoundedBody(res, MAX_PROVIDER_RESPONSE_BYTES);
    return bytes ? new TextDecoder().decode(bytes) : "";
  } catch {
    return "";
  }
}

/** The client and endpoint {@link revokeOAuth2Token} calls. */
export interface RevokeOAuth2TokenInput extends Pick<
  RevocationRequest,
  "provider" | "displayName" | "endpoint" | "fetch"
> {
  /** The connection's tokens; the refresh token is the one sent, if any. */
  tokens: Pick<ExternalTokens, "accessToken" | "refreshToken">;
  /** The `Authorization` header for a client that authenticates with one. */
  authorization?: string;
  /** Client authentication for the body. */
  clientParams: Record<string, string>;
}

/** Revokes a connection's tokens at an RFC 7009 endpoint. */
export async function revokeOAuth2Token(
  input: RevokeOAuth2TokenInput,
): Promise<void> {
  const { refreshToken, accessToken } = input.tokens;
  const token = (refreshToken ?? accessToken).expose();
  await sendRevocation({
    ...input,
    method: "POST",
    credentials: [
      token,
      input.clientParams.client_secret,
      ...headerCredentials(input.authorization),
    ],
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      ...(input.authorization === undefined
        ? {}
        : { Authorization: input.authorization }),
    },
    body: new URLSearchParams({
      token,
      token_type_hint: refreshToken ? "refresh_token" : "access_token",
      ...input.clientParams,
    }).toString(),
  });
}
