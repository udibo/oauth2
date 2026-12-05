/**
 * Whether a JWT `exp` claim has passed at `nowMs`, by `spec/expiry.yaml`:
 * compared in seconds, expired when `floor(now / 1000) >= exp + skew`. An
 * `exp` or skew that is not a finite number counts as expired; a missing
 * `exp` counts as expired unless `required` is false.
 */
export function isJwtExpired(
  exp: unknown,
  nowMs: number,
  skewSeconds = 0,
  required = true,
): boolean {
  if (exp === undefined && !required) return false;
  if (typeof exp !== "number") return true;
  const deadline = exp + skewSeconds;
  return !Number.isFinite(deadline) || Math.floor(nowMs / 1000) >= deadline;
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
