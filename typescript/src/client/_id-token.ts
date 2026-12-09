import { markUpstream } from "../_upstream.ts";
import { ServerError } from "../errors.ts";
import { base64urlDecode } from "../utils/crypto.ts";
import { isJwtExpired } from "../utils/_expiry.ts";

/**
 * Clock tolerance, in seconds, for an ID token's `exp`
 * (`id_token_clock_tolerance` in `spec/defaults.yaml`).
 */
export const ID_TOKEN_CLOCK_TOLERANCE_SECONDS = 120;

/** What an ID token from the token endpoint is held to. */
export interface IdTokenExpectations {
  /** Issuers the `iss` claim may equal; empty when no issuer is known. */
  issuers: readonly string[];
  clientId: string;
  nowMs: number;
}

/**
 * Throws unless the ID token's payload decodes and its `iss`, `aud` and
 * `exp` (with {@link ID_TOKEN_CLOCK_TOLERANCE_SECONDS} of tolerance) pass
 * OpenID Connect Core 1.0 §3.1.3.7 steps 2, 3 and 9. The
 * signature is not checked: the token came over TLS straight from the token
 * endpoint (step 6).
 */
export function assertIdTokenClaims(
  idToken: unknown,
  expected: IdTokenExpectations,
): void {
  const problem = idTokenProblem(idToken, expected);
  if (problem) {
    throw markUpstream(
      new ServerError(
        `the token endpoint returned an id_token ${problem} ` +
          "(OpenID Connect Core 1.0 §3.1.3.7)",
      ),
    );
  }
}

function idTokenProblem(
  idToken: unknown,
  { issuers, clientId, nowMs }: IdTokenExpectations,
): string | undefined {
  const claims = decodePayload(idToken);
  if (!claims) return "that is not a JWT with a JSON object payload";
  if (issuers.length > 0 && !issuers.includes(claims.iss as string)) {
    return "whose iss is not the issuer";
  }
  const aud = claims.aud;
  const audiences = Array.isArray(aud) ? aud : [aud];
  if (!audiences.includes(clientId)) {
    return "whose aud does not include this client";
  }
  if (isJwtExpired(claims.exp, nowMs, ID_TOKEN_CLOCK_TOLERANCE_SECONDS)) {
    return "that has expired";
  }
  return undefined;
}

function decodePayload(idToken: unknown): Record<string, unknown> | undefined {
  if (typeof idToken !== "string") return undefined;
  const parts = idToken.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const payload: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(
        base64urlDecode(parts[1]),
      ),
    );
    return typeof payload === "object" &&
      payload !== null &&
      !Array.isArray(payload)
      ? (payload as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}
