import { describe, it } from "vitest";
import { expectSuiteFails, runSuiteInChild } from "./_test_child.ts";

describe("runDiscoveryCacheContractTests", () => {
  it("fails a cache that loads per caller and one whose waiters load again after a failure", async () => {
    const run = await runSuiteInChild(
      "src/testing/contract/_test_uncoalesced_discovery.ts",
    );
    expectSuiteFails(
      run,
      [
        "a cache that loads once per caller gives a caller that overlaps a load that load's metadata",
        "a cache that loads once per caller gives a caller that overlaps a failed load that load's error, and loads again for a later call",
        "a cache that loads once per caller keeps the shared load for its first caller when a follower stops waiting",
        "a cache whose waiters load again after a failure gives a caller that overlaps a failed load that load's error, and loads again for a later call",
      ],
      "these caches",
    );
  });
});
