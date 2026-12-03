/** Reads the RFC 7800 `cnf` claim of a DPoP-bound token. @module */
import type { TokenConfirmation } from "../models/token.ts";

/**
 * The `cnf` key binding in verified claims: `undefined` when there is none,
 * `null` when one is present without a non-empty string `jkt`, which a reader
 * refuses rather than read as a bearer token.
 */
export function confirmationFromClaims(
  claims: Record<string, unknown>,
): TokenConfirmation | null | undefined {
  const { cnf } = claims;
  if (cnf === undefined) return undefined;
  if (typeof cnf !== "object" || cnf === null) return null;
  const { jkt } = cnf as Record<string, unknown>;
  return typeof jkt === "string" && jkt !== "" ? { jkt } : null;
}
