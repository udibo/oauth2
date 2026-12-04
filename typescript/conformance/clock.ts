/**
 * The control-API clock both conformance harnesses share, per
 * `conformance/HARNESS.md`.
 *
 * @module
 */
import type { ManualClock } from "../src/testing/clock.ts";

/** The seed's default `clock`, 2026-01-01T00:00:00Z, per `conformance/HARNESS.md`. */
export const DEFAULT_CLOCK_SECONDS = 1767225600;

/**
 * Applies a `POST /__conformance/clock` body, `{ set }` or `{ advance }` in
 * epoch seconds, and returns why it was refused, if it was.
 */
export function moveClock(
  clock: ManualClock,
  body: unknown,
): string | undefined {
  const move = (body ?? {}) as { set?: unknown; advance?: unknown };
  if (Number.isInteger(move.set) && move.advance === undefined) {
    clock.set((move.set as number) * 1000);
    return undefined;
  }
  if (
    Number.isInteger(move.advance) &&
    (move.advance as number) > 0 &&
    move.set === undefined
  ) {
    clock.advance((move.advance as number) * 1000);
    return undefined;
  }
  return "the body is { set: <epoch seconds> } or { advance: <positive seconds> }";
}
