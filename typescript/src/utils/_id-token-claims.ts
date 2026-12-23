/**
 * The ID token claim rules every consumer applies after the signature
 * verifies: `DirectClient`, the BFFs and the external sign-in connectors.
 *
 * @module
 */

import { isJwtExpired } from "./_expiry.ts";
import { timingSafeEqualString } from "./crypto.ts";
import { sanitizeProviderText } from "./text.ts";

/** What {@link idTokenClaimsProblem} checks the claims against. */
export interface IdTokenClaimsRules {
  /** The decoded, signature-verified claims. */
  claims: Record<string, unknown>;
  /** The issuers `iss` may equal; at least one. */
  issuers: readonly string[];
  /** The client id `aud` must contain. */
  clientId: string;
  /** The nonce sent on the authorization request; omit when none was sent. */
  expectedNonce?: string;
  /** `"ignore"` skips the `azp` check; `"conditional"` by default. */
  azp?: "conditional" | "ignore";
  /** Clock-skew allowance for `exp`, `nbf` and a future `iat`, in seconds. */
  leewaySeconds: number;
  /** The current time in epoch milliseconds. */
  now: number;
  /**
   * The `iss` and `sub` of the ID token this one replaces (a refresh), which
   * it must repeat (OpenID Connect Core 1.0 §12.2).
   */
  original?: { iss: unknown; sub: unknown };
}

/** Why an ID token's claims were refused. */
export interface IdTokenClaimsProblem {
  code: "invalid" | "nonce_mismatch";
  message: string;
}

const quote = (value: unknown): string =>
  sanitizeProviderText(
    typeof value === "string"
      ? value
      : (JSON.stringify(value) ?? String(value)),
  );

/**
 * Applies OpenID Connect Core 1.0 §3.1.3.7 in order: `iss`, `aud`, `azp`
 * (when `aud` has several values or `azp` is present), `exp` (required),
 * `iat` (required) and `nbf`, neither further ahead than the tolerance, then
 * `nonce` when one was sent, then for a refreshed token the original `iss`
 * and `sub`. `acr` and `auth_time` are not checked. Returns the first
 * problem, or `undefined` when every rule holds.
 */
export function idTokenClaimsProblem(
  rules: IdTokenClaimsRules,
): IdTokenClaimsProblem | undefined {
  const { claims, issuers, clientId, expectedNonce, leewaySeconds } = rules;
  const invalid = (message: string): IdTokenClaimsProblem => ({
    code: "invalid",
    message,
  });
  if (!issuers.some((issuer) => claims.iss === issuer)) {
    return invalid(
      `id_token "iss" is "${quote(claims.iss)}" but the expected issuer is ` +
        `"${issuers[0]}" — the token was issued by a different provider, or the ` +
        `configured issuer points at a proxy or the wrong tenant.`,
    );
  }
  const aud = claims.aud;
  const audienceOk =
    aud === clientId || (Array.isArray(aud) && aud.includes(clientId));
  if (!audienceOk) {
    return invalid(
      `id_token "aud" (${quote(aud)}) does not include clientId ` +
        `"${clientId}" — the token was issued to a different client ` +
        `registration.`,
    );
  }
  const audienceCount = Array.isArray(aud) ? aud.length : 1;
  if (
    (rules.azp ?? "conditional") === "conditional" &&
    (audienceCount > 1 || claims.azp !== undefined) &&
    claims.azp !== clientId
  ) {
    return invalid(
      `id_token "azp" (${quote(claims.azp)}) is not this clientId ` +
        `"${clientId}" — the token's authorized party is a different client ` +
        `(OpenID Connect Core §3.1.3.7).`,
    );
  }
  if (isJwtExpired(claims.exp, rules.now, leewaySeconds)) {
    return invalid(
      `id_token is expired or has no "exp" claim (exp=${quote(claims.exp)}) — reject per OpenID Connect Core §3.1.3.7. Ask the user to start ` +
        `again.`,
    );
  }
  if (claims.iat === undefined) {
    return invalid(
      `id_token has no "iat" claim, which OpenID Connect Core §2 requires.`,
    );
  }
  const nowSeconds = Math.floor(rules.now / 1000);
  for (const name of ["iat", "nbf"] as const) {
    const value = claims[name];
    if (
      value !== undefined &&
      !(typeof value === "number" && value <= nowSeconds + leewaySeconds)
    ) {
      return invalid(
        `id_token "${name}" (${quote(value)}) is not a time at ` +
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
    return {
      code: "nonce_mismatch",
      message:
        `id_token "nonce" does not match this sign-in attempt — possible token ` +
        `replay or a mixed-up callback. Ask the user to start again.`,
    };
  }
  if (rules.original) {
    if (
      claims.iss !== rules.original.iss ||
      claims.sub !== rules.original.sub
    ) {
      return invalid(
        `a refreshed id_token must keep the original "iss" and "sub" ` +
          `(OpenID Connect Core §12.2).`,
      );
    }
  }
  return undefined;
}
