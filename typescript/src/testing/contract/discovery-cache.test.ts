import { describe, expect, it } from "vitest";
import { runSuiteInChild } from "./_test_child.ts";

describe("runDiscoveryCacheContractTests", () => {
  it("fails a cache that loads per caller and one whose waiters load again after a failure", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_uncoalesced_discovery.ts",
    );
    const failed = run.tests
      .filter((test) => test.status === "failed")
      .map((test) => test.fullName)
      .sort();

    expect(
      run.exitCode,
      `the suite must fail these caches:\n${run.output}`,
    ).not.toBe(0);
    expect(failed).toStrictEqual(
      [
        "a cache that loads once per caller gives a caller that overlaps a load that load's metadata",
        "a cache that loads once per caller gives a caller that overlaps a failed load that load's error, and loads again for a later call",
        "a cache that loads once per caller keeps the shared load for its first caller when a follower stops waiting",
        "a cache whose waiters load again after a failure gives a caller that overlaps a failed load that load's error, and loads again for a later call",
      ].sort(),
    );
  });
});
