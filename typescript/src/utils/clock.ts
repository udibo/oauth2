/**
 * The time source the package reads.
 *
 * Every server, service, client and adapter that needs the current time takes
 * a `clock` option and reads it from there instead of from `Date.now()`, so a
 * test or conformance harness can control time by passing one clock to all of
 * them. Leave the option out in production: it defaults to
 * {@linkcode systemClock}.
 *
 * @example
 * ```ts
 * import { type Clock, systemClock } from "@udibo/oauth2/clock";
 *
 * const clock: Clock = systemClock;
 * const expiresAt = new Date(clock.now() + 60_000);
 * ```
 *
 * @module
 */

/**
 * A source of the current time. Implement it to control time in tests; the
 * package's own controllable implementation is `ManualClock` from
 * `@udibo/oauth2/testing`.
 *
 * @example
 * ```ts
 * import type { Clock } from "@udibo/oauth2/clock";
 *
 * const frozen: Clock = { now: () => Date.UTC(2030, 0, 1) };
 * ```
 */
export interface Clock {
  /** The current time in milliseconds since the Unix epoch. */
  now(): number;
}

/**
 * The real wall clock, and the default for every `clock` option.
 *
 * @example
 * ```ts
 * import { systemClock } from "@udibo/oauth2/clock";
 *
 * const nowSeconds = Math.floor(systemClock.now() / 1000);
 * ```
 */
export const systemClock: Clock = Object.freeze({
  now: (): number => Date.now(),
});

/** Whole seconds since the Unix epoch, as JWT `iat`, `exp` and `nbf` claims use. */
export function epochSeconds(clock: Clock): number {
  return Math.floor(clock.now() / 1000);
}
