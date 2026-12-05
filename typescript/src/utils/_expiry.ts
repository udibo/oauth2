/**
 * Whether a JWT `exp` claim has passed at `nowMs`, by `spec/expiry.yaml`:
 * compared in whole seconds, expired when `floor(now / 1000) >= exp + skew`.
 */
export function isJwtExpired(
  exp: unknown,
  nowMs: number,
  skewSeconds = 0,
): boolean {
  if (typeof exp !== "number" || !Number.isFinite(exp)) return true;
  return Math.floor(nowMs / 1000) >= exp + skewSeconds;
}

/**
 * Whether a stored expiry time has passed at `nowMs`, by `spec/expiry.yaml`:
 * expired when `now >= expiresAt + skew`; an invalid time counts as passed.
 */
export function isPast(
  expiresAt: Date | number,
  nowMs: number,
  skewSeconds = 0,
): boolean {
  const deadline =
    (typeof expiresAt === "number" ? expiresAt : expiresAt.getTime()) +
    skewSeconds * 1000;
  return !Number.isFinite(deadline) || nowMs >= deadline;
}
