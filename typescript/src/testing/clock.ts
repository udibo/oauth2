/**
 * A clock tests move by hand.
 *
 * @module
 */

import type { Clock } from "../utils/clock.ts";

/**
 * A {@linkcode Clock} that stands still until a test moves it. Pass one
 * instance to every server, service and client under test so they agree on
 * the time, then call {@linkcode ManualClock.advance} to cross an expiry
 * without waiting or faking global timers.
 *
 * @example
 * ```ts
 * import { ManualClock } from "@udibo/oauth2/testing";
 *
 * const clock = new ManualClock(Date.UTC(2030, 0, 1));
 * clock.advance(60_000);
 * console.log(new Date(clock.now()).toISOString()); // 2030-01-01T00:01:00.000Z
 * ```
 */
export class ManualClock implements Clock {
  #now: number;

  /**
   * Starts at `start`, epoch milliseconds or a `Date`. Defaults to the real
   * time when the clock is created.
   *
   * @throws {RangeError} If `start` is not a finite time.
   */
  constructor(start: number | Date = Date.now()) {
    this.#now = toTime(start);
  }

  /** The time this clock was last set to, in epoch milliseconds. */
  now(): number {
    return this.#now;
  }

  /**
   * Moves the clock forward by `ms` milliseconds.
   *
   * @throws {RangeError} If `ms` is negative or not finite.
   */
  advance(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) {
      throw new RangeError("advance takes a finite, non-negative duration");
    }
    this.#now += ms;
  }

  /**
   * Sets the clock to `time`, epoch milliseconds or a `Date`. Unlike
   * {@linkcode ManualClock.advance} it may move backwards, to test a clock
   * that jumps.
   *
   * @throws {RangeError} If `time` is not a finite time.
   */
  set(time: number | Date): void {
    this.#now = toTime(time);
  }
}

function toTime(time: number | Date): number {
  const ms = typeof time === "number" ? time : time.getTime();
  if (!Number.isFinite(ms)) throw new RangeError("invalid time");
  return ms;
}
