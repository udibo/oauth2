/**
 * Checks for identity service options, so a typo or an out-of-range number
 * fails at construction instead of quietly weakening a protection.
 *
 * @module
 */

/**
 * Whether `mode` (default `"enforce"`) enforces.
 *
 * @throws {TypeError} When `mode` is neither `"enforce"` nor `"log-only"`:
 * any other value (a typo such as `"Enforce"`) would otherwise run log-only.
 */
export function enforces(mode: unknown, owner: string): boolean {
  if (mode === undefined || mode === "enforce") return true;
  if (mode === "log-only") return false;
  throw new TypeError(
    `${owner} protectionMode must be "enforce" or "log-only", got ${
      typeof mode === "string" ? JSON.stringify(mode) : typeof mode
    }`,
  );
}

/**
 * `value`, a whole number of at least 1 (and at most `maximum`).
 *
 * @throws {TypeError} When it is not.
 */
export function positiveInteger(
  name: string,
  value: number,
  maximum?: number,
): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1 ||
    (maximum !== undefined && value > maximum)
  ) {
    const bound = maximum === undefined ? "" : ` of at most ${maximum}`;
    throw new TypeError(`${name} must be a positive integer${bound}`);
  }
  return value;
}

/**
 * `value`, a number of milliseconds above zero. It must be finite unless
 * `allowInfinity` is set, for a window that never ends.
 *
 * @throws {TypeError} When it is not: a zero or negative lifetime would mint
 * tokens that are already expired.
 */
export function positiveMs(
  name: string,
  value: number,
  { allowInfinity = false }: { allowInfinity?: boolean } = {},
): number {
  const inRange =
    Number.isFinite(value) || (allowInfinity && value === Infinity);
  if (typeof value !== "number" || !inRange || value <= 0) {
    throw new TypeError(`${name} must be a positive number of milliseconds`);
  }
  return value;
}

/**
 * `value`, a finite number of milliseconds of zero or more.
 *
 * @throws {TypeError} When it is not.
 */
export function nonNegativeMs(name: string, value: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new TypeError(
      `${name} must be a non-negative number of milliseconds`,
    );
  }
  return value;
}
