import { describe, expect, it } from "vitest";
import { librarySourceMatches } from "../_test_sources.ts";
import { epochSeconds, systemClock } from "./clock.ts";

const CLOCK_SOURCES = new Set(["utils/clock.ts", "testing/clock.ts"]);
const REAL_TIME_PREFIXES = ["testing/contract/", "cli/", "react/"];

describe("systemClock", () => {
  it("reads the real time", () => {
    const before = Date.now();
    const now = systemClock.now();
    expect(now).toBeGreaterThanOrEqual(before);
    expect(now).toBeLessThanOrEqual(Date.now());
  });

  it("cannot be replaced", () => {
    expect(Object.isFrozen(systemClock)).toBe(true);
  });
});

describe("epochSeconds", () => {
  it("floors the clock to whole seconds", () => {
    expect(epochSeconds({ now: () => 1_700_000_000_999 })).toBe(1_700_000_000);
  });
});

describe("library time reads", () => {
  it("go through an injected Clock instead of Date.now() or new Date()", async () => {
    const offenders = await librarySourceMatches(
      /\bDate\.now\(\)|\bnew Date\(\)/,
      (path) =>
        CLOCK_SOURCES.has(path) ||
        REAL_TIME_PREFIXES.some((prefix) => path.startsWith(prefix)),
    );
    expect(offenders).toStrictEqual([]);
  });
});
