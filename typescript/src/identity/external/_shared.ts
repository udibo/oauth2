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

import { isJwtExpired } from "../../utils/_expiry.ts";
import { authorizationResponseIssuerProblem } from "../../client/_issuer-refusal.ts";
import { isOAuth2Error } from "../../errors.ts";
import { readBoundedBody } from "../../utils/_body.ts";
import { timingSafeEqualString } from "../../utils/crypto.ts";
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
export function describeError(error: unknown): string {
  if (isOAuth2Error(error)) {
    const code = sanitizeProviderText(error.extensions.error ?? "server_error");
    const description = sanitizeProviderText(
      error.extensions.error_description ?? error.message,
    );
    return description && description !== code
      ? `${code}: ${description}`
      : code;
  }
  return sanitizeProviderText(
    error instanceof Error ? error.message : String(error),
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
 * error message, e.g. `"the Acme profile endpoint"`.
 *
 * @throws {ExternalAuthError} `provider_error` when the body is larger than
 *   the cap or stops arriving.
 */
export async function readProviderText(
  res: Response,
  provider: string,
  source: string,
  maxBytes: number = MAX_PROVIDER_RESPONSE_BYTES,
): Promise<string> {
  let bytes: Uint8Array | null;
  try {
    bytes = await readBoundedBody(res, maxBytes);
  } catch (error) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `${source} response could not be read (${describeError(error)}).`,
      { cause: error },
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
 * Reads a failed response's body into a bounded, single-line `": <text>"`
 * suffix to append to an error message, or `""` when the body is empty,
 * unreadable, or larger than {@link MAX_PROVIDER_RESPONSE_BYTES}. Consumes
 * the body, so the caller must not read it again.
 */
export async function readErrorBody(res: Response): Promise<string> {
  try {
    const bytes = await readBoundedBody(res, MAX_PROVIDER_RESPONSE_BYTES);
    if (!bytes) return "";
    const snippet = sanitizeProviderText(new TextDecoder().decode(bytes));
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
 * Renders a value a provider chose for an error message: a string as is, any
 * other value as JSON, then {@link sanitizeProviderText}-bounded.
 */
export function quoteProviderValue(value: unknown): string {
  return sanitizeProviderText(
    typeof value === "string"
      ? value
      : (JSON.stringify(value) ?? String(value)),
  );
}

/**
 * Enforces these OpenID Connect Core §3.1.3.7 claim checks, in order: `iss`,
 * `aud`, `azp`, `exp` (a missing `exp` fails), `iat` (required) and `nbf`
 * (when present), neither further ahead than the clock tolerance, and `nonce`
 * (only when `expectedNonce` is given). `acr` and `auth_time` are not checked.
 * Callers verify the signature (or establish the token's provenance)
 * themselves before calling this.
 *
 * Throws {@link ExternalAuthError} with code `nonce_mismatch` when the `nonce`
 * claim does not match, and `provider_error` for every other rule.
 */
export function assertIdTokenClaims(input: IdTokenClaimsInput): void {
  const { provider, claims, issuer, clientId, expectedNonce } = input;
  if (claims.iss !== issuer) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `id_token "iss" is "${quoteProviderValue(claims.iss)}" but the expected issuer is ` +
        `"${issuer}" — the token was issued by a different provider, or the ` +
        `configured issuer points at a proxy or the wrong tenant.`,
    );
  }
  const aud = claims.aud;
  const audienceOk =
    aud === clientId || (Array.isArray(aud) && aud.includes(clientId));
  if (!audienceOk) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `id_token "aud" (${quoteProviderValue(aud)}) does not include clientId ` +
        `"${clientId}" — the token was issued to a different client ` +
        `registration.`,
    );
  }
  const audienceCount = Array.isArray(aud) ? aud.length : 1;
  if (
    (input.azp ?? "conditional") === "conditional" &&
    (audienceCount > 1 || claims.azp !== undefined) &&
    claims.azp !== clientId
  ) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `id_token "azp" (${quoteProviderValue(claims.azp)}) is not this clientId ` +
        `"${clientId}" — the token's authorized party is a different client ` +
        `(OpenID Connect Core §3.1.3.7).`,
    );
  }
  const exp = claims.exp;
  const leewaySeconds = input.leewaySeconds ?? ID_TOKEN_EXPIRY_LEEWAY_SECONDS;
  if (isJwtExpired(exp, input.now, leewaySeconds)) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `id_token is expired or has no "exp" claim (exp=${quoteProviderValue(exp)}) — reject per OpenID Connect Core §3.1.3.7. Ask the user to start ` +
        `again.`,
    );
  }
  const nowSeconds = Math.floor(input.now / 1000);
  if (claims.iat === undefined) {
    throw new ExternalAuthError(
      provider,
      "provider_error",
      `id_token has no "iat" claim, which OpenID Connect Core §2 requires.`,
    );
  }
  for (const name of ["iat", "nbf"] as const) {
    const value = claims[name];
    if (
      value !== undefined &&
      !(typeof value === "number" && value <= nowSeconds + leewaySeconds)
    ) {
      throw new ExternalAuthError(
        provider,
        "provider_error",
        `id_token "${name}" (${quoteProviderValue(value)}) is not a time at ` +
          `or before now plus ${leewaySeconds}s of clock tolerance — the ` +
          `provider's clock is wrong, or the token is not valid yet.`,
      );
    }
  }
  if (
    expectedNonce !== undefined &&
    !(
      typeof claims.nonce === "string" &&
      timingSafeEqualString(claims.nonce, expectedNonce)
    )
  ) {
    throw new ExternalAuthError(
      provider,
      "nonce_mismatch",
      `id_token "nonce" does not match this sign-in attempt — possible token ` +
        `replay or a mixed-up callback. Ask the user to start again.`,
    );
  }
}
