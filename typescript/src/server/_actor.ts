/** Reads the RFC 8693 `act` claim from verified claims. @module */
import type { ActorClaim } from "../models/token.ts";

const MAX_DEPTH = 8;

function actorOf(value: unknown, depth: number): ActorClaim | null {
  if (depth > MAX_DEPTH || typeof value !== "object" || value === null) {
    return null;
  }
  const { sub, client_id: clientId, act } = value as Record<string, unknown>;
  if (typeof sub !== "string" || !sub) return null;
  if (typeof clientId !== "string" || !clientId) return null;
  const actor: ActorClaim = { sub, client_id: clientId };
  if (act !== undefined) {
    const inner = actorOf(act, depth + 1);
    if (!inner) return null;
    actor.act = inner;
  }
  return actor;
}

/**
 * The `act` chain in verified claims: `undefined` when there is none, `null`
 * when one is present but malformed (a level without a string `sub` and
 * `client_id`, or nested deeper than 8 levels), which a reader refuses.
 */
export function actorFromClaims(
  claims: Record<string, unknown>,
): ActorClaim | null | undefined {
  return claims.act === undefined ? undefined : actorOf(claims.act, 1);
}
