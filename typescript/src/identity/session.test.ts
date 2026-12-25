import { assert, describe, expect, it } from "vitest";
import {
  isRecentlyAuthenticated,
  type ListableSessionService,
  type RevocableSessionService,
  supportsSessionListing,
} from "./session.ts";

describe("isRecentlyAuthenticated", () => {
  const NOW = 1_000_000;
  const FIVE_MIN = 5 * 60_000;

  it("is true within the window, false past it", () => {
    expect(isRecentlyAuthenticated(NOW - 60_000, FIVE_MIN, NOW)).toStrictEqual(
      true,
    );
    expect(
      isRecentlyAuthenticated(NOW - FIVE_MIN, FIVE_MIN, NOW),
    ).toStrictEqual(true);
    expect(
      isRecentlyAuthenticated(NOW - FIVE_MIN - 1, FIVE_MIN, NOW),
    ).toStrictEqual(false);
  });

  it("treats a missing/zero timestamp as not recent", () => {
    expect(isRecentlyAuthenticated(0, FIVE_MIN, NOW)).toStrictEqual(false);
  });

  it("treats a timestamp after now as recent only within maxAgeMs", () => {
    expect(
      isRecentlyAuthenticated(NOW + FIVE_MIN, FIVE_MIN, NOW),
    ).toStrictEqual(true);
    expect(
      isRecentlyAuthenticated(NOW + FIVE_MIN + 1, FIVE_MIN, NOW),
    ).toStrictEqual(false);
  });
});

describe("supportsSessionListing", () => {
  const revokeOnly: RevocableSessionService = {
    revokeAllByUser: () => Promise.resolve(0),
    revokeOthers: () => Promise.resolve(0),
  };

  it("narrows a store that opts in", () => {
    const listable: RevocableSessionService & ListableSessionService = {
      ...revokeOnly,
      listByUser: () => Promise.resolve([]),
    };
    assert(supportsSessionListing(listable));
  });

  it("rejects a revoke-only store", () => {
    expect(supportsSessionListing(revokeOnly)).toBeFalsy();
  });
});
