/**
 * The `authorization_code` token exchange the plain-OAuth2 connectors post
 * through — {@link githubProvider}, {@link oauth2Provider} (and its
 * {@link discordProvider} preset), {@link appleProvider} and
 * {@link microsoftProvider}.
 * {@link oidcProvider}, and {@link googleProvider} on top of it, exchange via
 * `DirectClient` instead and do not reach this module. Not part of the public
 * API.
 *
 * @module
 */

import {
  describeJsonValue,
  describeMediaType,
  isJsonObject,
  safeParse,
} from "../../client/_http.ts";
import { packageDeadlineSignal } from "../../utils/_default-fetch.ts";
import {
  causeWithout,
  describeError,
  describeWithout,
  MAX_PROVIDER_RESPONSE_BYTES,
  PROVIDER_REQUEST_TIMEOUT_MS,
  redactSent,
  sanitizeProviderText,
} from "./_shared.ts";
import { headerCredentials } from "./_client-auth.ts";
import { ExternalAuthError } from "./errors.ts";

/** Input for {@link runTokenExchange}. */
export interface TokenExchangeInput {
  /** Provider id carried on every thrown {@link ExternalAuthError}. */
  provider: string;
  /** Human-readable provider name used in the error messages. */
  displayName: string;
  /** The provider's token endpoint. */
  endpoint: string;
  /**
   * The form body to POST. Client authentication must already be in it, unless
   * `authorization` carries it.
   */
  body: URLSearchParams;
  /** The `Authorization` header, for a client that authenticates with one. */
  authorization?: string;
  /**
   * Called with the OAuth2 error code the provider reported and the response's
   * status, before the error is thrown.
   */
  onReportedError?: (code: string, status: number) => void;
  /**
   * The token-response field the connector cannot proceed without — usually
   * `"access_token"`, or `"id_token"` for a connector that only reads claims.
   */
  requiredField: string;
  /**
   * Fetch implementation for the exchange. A wrapper **must forward the whole
   * `RequestInit`** — `redirect` and `signal` in particular. They are the only
   * channel the redirect refusal and the deadline reach the transport, so a
   * wrapper that rebuilds `init` from scratch silently reopens the credential
   * replay hole.
   */
  fetch: typeof fetch;
  /** Guidance appended when a failure carries no OAuth2 error code. */
  httpErrorHint: string;
  /** Guidance appended for the OAuth2 error code the provider reported. */
  tokenErrorHint: (code: string | undefined) => string;
}

/** A token response that cleared every step of {@link runTokenExchange}. */
export interface TokenExchangeResult {
  /** The value of {@link TokenExchangeInput.requiredField}, non-empty. */
  value: string;
  /** The full token-response body, for provider-specific fields. */
  raw: Record<string, unknown>;
}

/**
 * Posts an authorization code or refresh token and returns a token response known to be a JSON
 * object carrying `requiredField`. Every failure throws
 * {@link ExternalAuthError} `provider_error`; a redirect is refused rather than
 * followed, so the client credentials are never replayed to another host.
 */
export async function runTokenExchange(
  input: TokenExchangeInput,
): Promise<TokenExchangeResult> {
  const { provider, displayName, requiredField } = input;
  const fail = (message: string, options?: ErrorOptions) =>
    new ExternalAuthError(provider, "provider_error", message, options);

  const sent = [
    ...CREDENTIAL_PARAMS.map((name) => input.body.get(name) ?? undefined),
    ...headerCredentials(input.authorization),
  ];

  let res: Response;
  try {
    res = await input.fetch(input.endpoint, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        ...(input.authorization === undefined
          ? {}
          : { Authorization: input.authorization }),
      },
      body: input.body,
      redirect: "manual",
      signal: packageDeadlineSignal(
        AbortSignal.timeout(PROVIDER_REQUEST_TIMEOUT_MS),
      ),
    });
  } catch (error) {
    throw fail(
      `could not reach the ${displayName} token endpoint ` +
        `(${describeWithout(error, sent)}). Try again.`,
      causeWithout(error, sent),
    );
  }

  if (isRedirect(res)) {
    await res.body?.cancel();
    throw fail(
      `token endpoint answered with a redirect (HTTP ${res.status}), which ` +
        `this exchange refuses to follow — replaying the client credentials ` +
        `to another host would leak them. Point the connector at the ` +
        `${displayName} token endpoint directly.`,
    );
  }

  const withoutCredentials = (text: string) => redactSent(text, sent);

  let body: BoundedBody = { text: "", oversized: false };
  let readError: unknown;
  try {
    body = await readBoundedBody(res);
  } catch (error) {
    readError = error;
  }

  if (!res.ok) {
    const reported = reportedOAuth2Error(
      safeParse(body.text),
      withoutCredentials,
    );
    if (reported) {
      input.onReportedError?.(reported.code, res.status);
      throw fail(
        `token endpoint responded with HTTP ${res.status}: ` +
          `"${reported.shownCode}"${reported.description}${reported.uri}. ` +
          `${input.tokenErrorHint(reported.code)} ${input.httpErrorHint}`,
      );
    }
    throw fail(
      `token endpoint responded with HTTP ${res.status}` +
        `${errorBodySuffix(withoutCredentials(body.text))}${body.oversized ? " (truncated)" : ""}` +
        `. ${input.httpErrorHint}`,
    );
  }

  if (readError) {
    throw fail(
      `the ${displayName} token endpoint response could not be read ` +
        `(${describeWithout(readError, sent)}).`,
      causeWithout(readError, sent),
    );
  }
  if (body.oversized) {
    throw fail(
      `the ${displayName} token endpoint response exceeded ` +
        `${MAX_PROVIDER_RESPONSE_BYTES} bytes — refusing to parse a token ` +
        `response this large.`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body.text);
  } catch (error) {
    throw fail(
      `the ${displayName} token endpoint returned ` +
        `${withoutCredentials(describeMediaType(res))} that was not valid JSON ` +
        `(${describeError(error, withoutCredentials)}).`,
      causeWithout(error, sent),
    );
  }
  if (!isJsonObject(parsed)) {
    throw fail(
      `the ${displayName} token endpoint returned ` +
        `${describeJsonValue(parsed)} where a JSON object was required.`,
    );
  }

  const reported = reportedOAuth2Error(parsed, withoutCredentials);
  if (reported) input.onReportedError?.(reported.code, res.status);
  const value = parsed[requiredField];
  if (reported || typeof value !== "string" || value.length === 0) {
    const code = reported?.shownCode ?? `missing ${requiredField}`;
    throw fail(
      `token exchange failed: "${code}"${reported?.description ?? ""}` +
        `${reported?.uri ?? ""}. ${input.tokenErrorHint(reported?.code)}`,
    );
  }
  return { value, raw: parsed };
}

const CREDENTIAL_PARAMS = [
  "client_secret",
  "code",
  "code_verifier",
  "refresh_token",
];

interface BoundedBody {
  text: string;
  oversized: boolean;
}

async function readBoundedBody(res: Response): Promise<BoundedBody> {
  if (!res.body) return { text: "", oversized: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let oversized = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.byteLength > MAX_PROVIDER_RESPONSE_BYTES) {
        oversized = true;
        break;
      }
      chunks.push(value);
      size += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const buffer = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    buffer.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(buffer), oversized };
}

interface ReportedOAuth2Error {
  /** As the provider sent it, to compare and never to quote. */
  code: string;
  shownCode: string;
  description: string;
  uri: string;
}

function reportedOAuth2Error(
  value: unknown,
  withoutCredentials: (text: string) => string,
): ReportedOAuth2Error | null {
  if (!isJsonObject(value)) return null;
  const raw = asString(value.error) ?? "";
  const code = sanitizeProviderText(raw);
  if (!code) return null;
  const shownCode = sanitizeProviderText(withoutCredentials(raw));
  const description = sanitizeProviderText(
    withoutCredentials(asString(value.error_description) ?? ""),
  );
  const uri = sanitizeProviderText(
    withoutCredentials(asString(value.error_uri) ?? ""),
  );
  return {
    code,
    shownCode,
    description: description ? ` (${description})` : "",
    uri: uri ? ` [${uri}]` : "",
  };
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function errorBodySuffix(text: string): string {
  const snippet = sanitizeProviderText(text);
  return snippet ? `: ${snippet}` : "";
}

function isRedirect(res: Response): boolean {
  return res.status >= 300 && res.status < 400;
}
