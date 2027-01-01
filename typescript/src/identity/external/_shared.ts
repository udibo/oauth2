/**
 * Internal helpers shared by the external-provider connectors.
 *
 * Not part of the public API — reach for a connector from
 * `@udibo/oauth2/identity/external` instead, which re-exports the one type an
 * adopter configures ({@link AzpPolicy}). The token exchange is
 * `_token-exchange.ts`.
 *
 * @module
 */

import type { Secret } from "../../models/secret.ts";
import { packageDeadlineSignal } from "../../utils/_default-fetch.ts";
import { idTokenClaimsProblem } from "../../utils/_id-token-claims.ts";
import { authorizationResponseIssuerProblem } from "../../client/_issuer-refusal.ts";
import { isOAuth2Error } from "../../errors.ts";
import { readBoundedBody } from "../../utils/_body.ts";
import {
  PROVIDER_TEXT_MAX_LENGTH,
  sanitizeProviderText,
} from "../../utils/text.ts";
import { ExternalAuthError } from "./errors.ts";

export { PROVIDER_TEXT_MAX_LENGTH, sanitizeProviderText };

/**
 * Clock tolerance, in seconds, when checking an id_token's `exp`, `nbf` and
 * `iat` claims (`id_token_clock_tolerance` in `spec/defaults.yaml`). The
 * default for {@link assertIdTokenClaims}.
 */
export const ID_TOKEN_EXPIRY_LEEWAY_SECONDS = 120;

/**
 * Returns the configured id_token clock tolerance, or the default.
 *
 * @throws {ExternalAuthError} `configuration` unless the value is a finite,
 *   non-negative number of seconds.
 */
export function idTokenClockTolerance(
  provider: string,
  seconds: number | undefined,
): number {
  if (seconds === undefined) return ID_TOKEN_EXPIRY_LEEWAY_SECONDS;
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) {
    throw new ExternalAuthError(
      provider,
      "configuration",
      `clockToleranceSeconds must be a finite, non-negative number of ` +
        `seconds (got ${String(seconds)}).`,
    );
  }
  return seconds;
}

/**
 * Renders a thrown value for an error message, unwrapping an OAuth2 error into
 * its `error` / `error_description` extensions so a provider-reported failure
 * is quoted rather than buried in a generic message. Every branch is
 * {@link sanitizeProviderText}-bounded: the thrown value routinely carries
 * provider bytes — a JSON parse error quotes the body it choked on, and an
 * OAuth2 error carries a description the provider wrote.
 */
export function describeError(
  error: unknown,
  redact: (text: string) => string = (text) => text,
): string {
  if (isOAuth2Error(error)) {
    const code = sanitizeProviderText(
      redact(error.extensions.error ?? "server_error"),
    );
    const description = sanitizeProviderText(
      redact(error.extensions.error_description ?? error.message),
    );
    return description && description !== code
      ? `${code}: ${description}`
      : code;
  }
  return sanitizeProviderText(
    redact(error instanceof Error ? error.message : String(error)),
  );
}

/**
 * Deadline, in milliseconds, on each request a connector sends to a provider —
 * the token exchange and the profile, UserInfo and key-set reads. Send it as
 * `signal: packageDeadlineSignal(AbortSignal.timeout(...))` on the `fetch`
 * init: that one signal covers the connect, the headers and the whole body, so
 * the body read after it needs no deadline of its own.
 */
export const PROVIDER_REQUEST_TIMEOUT_MS = 10_000;

/**
 * Response bytes a connector reads from a provider endpoint — token, profile,
 * UserInfo, or key set — before refusing the response.
 */
export const MAX_PROVIDER_RESPONSE_BYTES: number = 64 * 1024;

/**
 * Reads `res`'s body as text, stopping and cancelling it past `maxBytes`
 * ({@link MAX_PROVIDER_RESPONSE_BYTES} unless given). `source` names the endpoint in the
 * error message, e.g. `"the Acme profile endpoint"`, and `sent` lists the
 * credentials the request carried, to keep out of it.
 *
 * @throws {ExternalAuthError} `provider_error` when the body is larger than
 *   the cap or stops arriving.
 */
export async function readProviderText(
  res: Response,
  provider: string,
  source: string,
  maxBytes: number = MAX_PROVIDER_RESPONSE_BYTES,
  sent: readonly (string | undefined)[] = [],
): Promise<string> {
  let bytes: Uint8Array | null;
  try {
    bytes = await readBoundedBody(res, maxBytes);
  } catch (error) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `${source} response could not be read (${describeWithout(error, sent)}).`,
      causeWithout(error, sent),
    );
  }
  if (!bytes) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `${source} response exceeded ${maxBytes} bytes — ` +
        `refusing to parse a response this large.`,
    );
  }
  return new TextDecoder().decode(bytes);
}

/**
 * Requests a provider's JSON endpoint with a bearer token, refusing redirects.
 * `source` names the endpoint in the error message, which never quotes the
 * token.
 *
 * @throws {ExternalAuthError} `provider_error` when the endpoint cannot be
 *   reached before the deadline.
 */
export async function fetchWithBearer(
  fetchImpl: typeof fetch,
  request: { url: string; accessToken: Secret; accept: string },
  provider: string,
  source: string,
): Promise<Response> {
  const token = request.accessToken.expose();
  try {
    return await fetchImpl(request.url, {
      redirect: "error",
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: request.accept,
      },
      signal: packageDeadlineSignal(
        AbortSignal.timeout(PROVIDER_REQUEST_TIMEOUT_MS),
      ),
    });
  } catch (error) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `could not reach ${source} (${describeWithout(error, [token])}). ` +
        `Try again.`,
      causeWithout(error, [token]),
    );
  }
}

/**
 * Parses `res`'s bounded body as JSON. `sent` lists the credentials the request
 * carried, to keep out of the error message.
 *
 * @throws {ExternalAuthError} `provider_error` when the body cannot be read
 *   ({@link readProviderText}) or is not valid JSON.
 */
export async function readProviderJson(
  res: Response,
  provider: string,
  source: string,
  sent: readonly (string | undefined)[] = [],
): Promise<unknown> {
  const text = await readProviderText(
    res,
    provider,
    source,
    MAX_PROVIDER_RESPONSE_BYTES,
    sent,
  );
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `${source} returned a response that was not valid JSON ` +
        `(${describeWithout(error, sent)}).`,
      causeWithout(error, sent),
    );
  }
}

/**
 * Reads a failed response's body into a bounded, single-line `": <text>"`
 * suffix to append to an error message, or `""` when the body is empty,
 * unreadable, or larger than {@link MAX_PROVIDER_RESPONSE_BYTES}. `sent` lists
 * the credentials the request carried, to keep out of the suffix. Consumes
 * the body, so the caller must not read it again.
 */
export async function readErrorBody(
  res: Response,
  sent: readonly (string | undefined)[] = [],
): Promise<string> {
  try {
    const bytes = await readBoundedBody(res, MAX_PROVIDER_RESPONSE_BYTES);
    if (!bytes) return "";
    const snippet = sanitizeProviderText(
      redactSent(new TextDecoder().decode(bytes), sent),
    );
    return snippet ? `: ${snippet}` : "";
  } catch {
    return "";
  }
}

/** Input to {@link assertAuthorizationResponseIssuer}. */
export interface AuthorizationResponseIssuerInput {
  /** The connector id, for the error prefix. */
  provider: string;
  /** The callback's `iss`, from {@link ExternalProfileInput.iss}. */
  iss: string | undefined;
  /** The provider's issuer identifier; `iss` must equal it exactly. */
  issuer: string;
  /** Whether the provider advertises `authorization_response_iss_parameter_supported`. */
  required: boolean;
}

/**
 * Refuses a callback whose `iss` (RFC 9207 §2.4) is not exactly `issuer`, or
 * is absent while `required`. Call it before redeeming the code.
 *
 * @throws {ExternalAuthError} `invalid_callback` when the response is refused.
 */
export function assertAuthorizationResponseIssuer(
  input: AuthorizationResponseIssuerInput,
): void {
  const problem = authorizationResponseIssuerProblem(
    input.iss === undefined ? [] : [input.iss],
    [input.issuer],
    input.required,
  );
  if (problem === undefined) return;
  throw new ExternalAuthError(
    input.provider,
    "invalid_callback",
    `${problem}. The callback did not come from "${input.issuer}" — a ` +
      `response from another provider replayed here, or a provider that ` +
      `does not send the issuer it advertises. Ask the user to start again.`,
  );
}

/**
 * Whether `value` may be a provider endpoint or issuer: an absolute `https`
 * URL, or plain `http` only when the host is written exactly `localhost`,
 * `127.0.0.1` or `[::1]` (any letter case, any port), for development. A URL
 * with user information, a fragment, or a backslash is refused, so every
 * language reads the same host from it.
 */
export function isProviderUrl(value: string): boolean {
  if (/[#\\]/.test(value) || !URL.canParse(value)) return false;
  const url = new URL(value);
  if (url.username !== "" || url.password !== "" || url.hostname === "") {
    return false;
  }
  if (url.protocol === "https:") return true;
  return (
    url.protocol === "http:" &&
    LOOPBACK_PREFIX.test(value) &&
    ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
  );
}

const LOOPBACK_PREFIX = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])([:/?]|$)/i;

/**
 * Whether `value` may be the callback URI of an external sign-in: any URL
 * {@link isProviderUrl} accepts, or plain `http` on a subdomain of
 * `localhost` written as dot-separated letters, digits and hyphens (such as
 * `http://tenant.localhost:8000/callback`), for development, since browsers
 * resolve every `*.localhost` name to loopback.
 */
export function isCallbackUri(value: string): boolean {
  if (isProviderUrl(value)) return true;
  if (/[#\\]/.test(value) || !URL.canParse(value)) return false;
  const url = new URL(value);
  return (
    url.username === "" &&
    url.password === "" &&
    LOCALHOST_SUBDOMAIN_PREFIX.test(value) &&
    LOCALHOST_SUBDOMAIN.test(url.hostname)
  );
}

const LOCALHOST_SUBDOMAIN = /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+localhost$/;
const LOCALHOST_SUBDOMAIN_PREFIX =
  /^http:\/\/([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+localhost([:/?]|$)/i;

/**
 * Drops one trailing `"/"` so issuer URLs compare and concatenate consistently
 * (`"https://x/"` and `"https://x"` identify the same issuer).
 */
export function stripTrailingSlash(value: string): string {
  return value.endsWith("/") ? value.slice(0, -1) : value;
}

/**
 * How {@link assertIdTokenClaims} treats an id_token's `azp` (authorized
 * party) claim.
 *
 * - `"conditional"` — OpenID Connect Core §3.1.3.7: when the token carries
 *   multiple audiences or an `azp` claim, `azp` must be this client id.
 * - `"ignore"` — skip the check. For a provider that legitimately reports a
 *   *different* authorized party than the client doing the exchange: Google's
 *   cross-client identity, where another client of the same project requests the
 *   token (`azp` is that client id) for this client's audience (`aud`), is the
 *   canonical case. Weakens §3.1.3.7 rules 4 and 5, so `aud` remains the only
 *   check binding the token to this registration — reach for it only when a real
 *   provider forces it. Configure it on
 *   {@link OidcProviderOptions.azp}/{@link GoogleProviderOptions.azp}.
 */
export type AzpPolicy = "conditional" | "ignore";

/** Input for {@link assertIdTokenClaims}. */
export interface IdTokenClaimsInput {
  /** Provider id carried on the thrown {@link ExternalAuthError}. */
  provider: string;
  /** The decoded id_token claims. */
  claims: Record<string, unknown>;
  /** The issuer the `iss` claim must equal exactly. */
  issuer: string;
  /** The client id the `aud` claim must contain. */
  clientId: string;
  /** The nonce sent on the authorize request; omit when none was sent. */
  expectedNonce?: string;
  /** How to check `azp`. Defaults to `"conditional"`. */
  azp?: AzpPolicy;
  /**
   * Clock-skew allowance for `exp`, `nbf` and a future `iat`, in seconds.
   * Defaults to {@link ID_TOKEN_EXPIRY_LEEWAY_SECONDS}.
   */
  leewaySeconds?: number;
  /** The current time in epoch milliseconds, for the time checks. */
  now: number;
}

/**
 * Enforces the shared ID token claim checks ({@link idTokenClaimsProblem}).
 * Callers verify the signature (or establish the token's provenance)
 * themselves before calling this.
 *
 * Throws {@link ExternalAuthError} with code `nonce_mismatch` when the `nonce`
 * claim does not match, and `provider_error` for every other rule.
 */
export function assertIdTokenClaims(input: IdTokenClaimsInput): void {
  const problem = idTokenClaimsProblem({
    claims: input.claims,
    issuers: [input.issuer],
    clientId: input.clientId,
    expectedNonce: input.expectedNonce,
    azp: input.azp,
    leewaySeconds: input.leewaySeconds ?? ID_TOKEN_EXPIRY_LEEWAY_SECONDS,
    now: input.now,
  });
  if (problem) {
    throw new ExternalAuthError(
      input.provider,
      problem.code === "nonce_mismatch" ? "nonce_mismatch" : "provider_error",
      problem.message,
    );
  }
}

const RESERVED_AUTHORIZATION_PARAMS = [
  "client_secret",
  "code_verifier",
  "access_token",
  "code_challenge",
  "code_challenge_method",
  "nonce",
];

/**
 * Refuses configured authorization parameters that name a credential or a
 * binding the connector owns. `names` lists each source's parameter names, and
 * `alsoReserved` the names only this connector refuses.
 *
 * @throws {ExternalAuthError} `configuration` naming the parameter.
 */
export function assertAuthorizationParams(
  provider: string,
  names: Iterable<string>[],
  alsoReserved: readonly string[] = [],
): void {
  const given = new Set(names.flatMap((source) => [...source]));
  for (const name of [...RESERVED_AUTHORIZATION_PARAMS, ...alsoReserved]) {
    if (given.has(name)) {
      throw new ExternalAuthError(
        provider,
        "configuration",
        `authorization parameters must not set "${name}": it is a credential ` +
          `or a binding the connector owns.`,
      );
    }
  }
}

/** Shorter values are left alone: replacing them would garble the message. */
const MIN_REDACTED_LENGTH = 8;

/**
 * Replaces each credential we sent in text a provider answered with, plain or
 * encoded, so an error message never carries one back. A piece of one is
 * replaced too: a length cap or a JSON parser's excerpt can cut it anywhere.
 */
export function redactSent(
  text: string,
  credentials: Iterable<string | undefined>,
): string {
  const inText = new Set(pieces(text));
  if (inText.size === 0) return text;
  const sent = new Set<string>();
  for (const credential of credentials) {
    if (credential === undefined) continue;
    for (const spelling of spellings(credential)) {
      for (const piece of pieces(spelling)) {
        if (inText.has(piece)) sent.add(piece);
      }
    }
  }
  if (sent.size === 0) return text;
  let redacted = "";
  let kept = 0;
  for (let start = 0; start + MIN_REDACTED_LENGTH <= text.length; start++) {
    if (!sent.has(text.slice(start, start + MIN_REDACTED_LENGTH))) continue;
    let end = start + MIN_REDACTED_LENGTH;
    while (sent.has(text.slice(end + 1 - MIN_REDACTED_LENGTH, end + 1))) {
      end++;
    }
    redacted += text.slice(kept, start) + REDACTED;
    kept = end;
    start = end - 1;
  }
  return redacted + text.slice(kept);
}

/**
 * Whether an error, or any error that caused it, quotes a credential we sent,
 * which makes it unfit to attach as a cause.
 */
export function quotesSent(
  error: unknown,
  credentials: readonly (string | undefined)[],
): boolean {
  const quoted = (text: unknown) =>
    typeof text === "string" && redactSent(text, credentials) !== text;
  for (let current = error; current instanceof Error; current = current.cause) {
    if (quoted(current.message) || Object.values(current).some(quoted)) {
      return true;
    }
    if (
      isOAuth2Error(current) &&
      Object.values(current.extensions).some(quoted)
    ) {
      return true;
    }
  }
  return false;
}

/** {@link describeError} without the credentials in `sent`. */
export function describeWithout(
  error: unknown,
  sent: readonly (string | undefined)[],
): string {
  return describeError(error, (text) => redactSent(text, sent));
}

/** `error` as the cause of another, unless it quotes a credential in `sent`. */
export function causeWithout(
  error: unknown,
  sent: readonly (string | undefined)[],
): ErrorOptions | undefined {
  return quotesSent(error, sent) ? undefined : { cause: error };
}

const REDACTED = "[REDACTED]";

function* pieces(text: string): Generator<string> {
  for (let end = MIN_REDACTED_LENGTH; end <= text.length; end++) {
    yield text.slice(end - MIN_REDACTED_LENGTH, end);
  }
}

/** The ways a provider may write back a credential it received. */
function spellings(credential: string): Set<string> {
  const form = new URLSearchParams({ v: credential })
    .toString()
    .slice("v=".length);
  const percent = encodeURIComponent(credential);
  return new Set([
    credential,
    form,
    percent,
    lowerCaseEscapes(form),
    lowerCaseEscapes(percent),
    credential.replaceAll("/", String.raw`\/`),
  ]);
}

function lowerCaseEscapes(encoded: string): string {
  return encoded.replaceAll(/%[0-9A-F]{2}/g, (escape) => escape.toLowerCase());
}
