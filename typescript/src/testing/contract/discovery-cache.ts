/**
 * Contract test suite for {@link DiscoveryCache} implementations, the
 * get-or-load cache of authorization server metadata shared by clients built
 * per request.
 *
 * A cache serves a fresh entry without loading again and never keeps a failed
 * load. A cache that coalesces loads also gives every caller that overlaps
 * one load that load's outcome, failure included: two callers asking for a
 * cold issuer together get the same answer, and only a call made after the
 * load finished loads again.
 *
 * @example Verify a Redis-backed cache
 * ```ts
 * import { runDiscoveryCacheContractTests } from "@udibo/oauth2/testing/contract";
 * import type { DiscoveryCache } from "@udibo/oauth2/client";
 *
 * declare function freshDiscoveryCache(): Promise<DiscoveryCache>;
 *
 * runDiscoveryCacheContractTests({
 *   describeName: "RedisDiscoveryCache satisfies DiscoveryCache contract",
 *   makeCache: freshDiscoveryCache,
 * });
 * ```
 *
 * @module
 */

import "../_secret-equality.ts";
import { setImmediate } from "node:timers/promises";
import { beforeEach, describe, expect, it } from "vitest";
import type { DiscoveryCache } from "../../client/discovery-cache.ts";
import type { AuthorizationServerMetadata } from "../../models/responses.ts";

/** Options for {@link runDiscoveryCacheContractTests}. */
export interface DiscoveryCacheContractOptions {
  /** Returns a fresh, empty cache for each test. */
  makeCache(): Promise<DiscoveryCache> | DiscoveryCache;
  /**
   * Set to `false` when the cache does not collapse overlapping misses for
   * one issuer into one load, as a cache spread over several processes may
   * not. The suite skips the overlap cases and registers an ignored case
   * naming what is not covered instead of passing in silence. Defaults to
   * `true`.
   */
  coalescesLoads?: boolean;
  /**
   * Overrides the name passed to the outer `describe` block. Defaults to
   * `"DiscoveryCache contract"`.
   */
  describeName?: string;
}

const ISSUER = "https://contract.example";

function metadata(): AuthorizationServerMetadata {
  return {
    issuer: ISSUER,
    authorization_endpoint: `${ISSUER}/authorize`,
    token_endpoint: `${ISSUER}/token`,
  };
}

interface HeldLoad {
  load: () => Promise<AuthorizationServerMetadata>;
  calls: () => number;
  started: Promise<void>;
  release: () => void;
}

function heldLoad(outcome: () => AuthorizationServerMetadata): HeldLoad {
  const started = Promise.withResolvers<void>();
  const gate = Promise.withResolvers<void>();
  let calls = 0;
  return {
    load: async () => {
      calls++;
      started.resolve();
      await gate.promise;
      return outcome();
    },
    calls: () => calls,
    started: started.promise,
    release: () => gate.resolve(),
  };
}

async function settle(): Promise<void> {
  for (let turn = 0; turn < 8; turn++) await setImmediate();
}

/**
 * Runs the {@link DiscoveryCache} contract suite. Call it from your own test
 * file; it registers `describe` / `it` blocks the test runner picks up.
 *
 * The overlap cases hold the first caller's load open, start a second caller,
 * give it a few event-loop turns to register, then release the load.
 */
export function runDiscoveryCacheContractTests(
  options: DiscoveryCacheContractOptions,
): void {
  const coalescesLoads = options.coalescesLoads ?? true;

  describe(options.describeName ?? "DiscoveryCache contract", () => {
    let cache: DiscoveryCache;

    beforeEach(async () => {
      cache = await options.makeCache();
    });

    it("serves a fresh entry without loading again [contract:discovery-cache/serves-fresh-entry-without-loading]", async () => {
      let calls = 0;
      const load = (): Promise<AuthorizationServerMetadata> => {
        calls++;
        return Promise.resolve(metadata());
      };

      const first = await cache.resolve(ISSUER, load);
      const second = await cache.resolve(ISSUER, load);

      expect(calls).toBe(1);
      expect(first.metadata).toStrictEqual(metadata());
      expect(second.metadata).toStrictEqual(metadata());
    });

    it("does not keep a failed load, so the next call loads again [contract:discovery-cache/does-not-keep-failed-load]", async () => {
      let calls = 0;
      const load = (): Promise<AuthorizationServerMetadata> => {
        calls++;
        return calls === 1
          ? Promise.reject(new Error("issuer unreachable"))
          : Promise.resolve(metadata());
      };

      await expect(cache.resolve(ISSUER, load)).rejects.toThrow(
        "issuer unreachable",
      );
      const recovered = await cache.resolve(ISSUER, load);

      expect(calls).toBe(2);
      expect(recovered.metadata).toStrictEqual(metadata());
    });

    if (coalescesLoads) {
      it("gives a caller that overlaps a load that load's metadata [contract:discovery-cache/gives-overlapping-caller-loads-metadata]", async () => {
        const held = heldLoad(metadata);

        const first = cache.resolve(ISSUER, held.load);
        await held.started;
        const second = cache.resolve(ISSUER, held.load);
        await settle();
        held.release();
        const results = await Promise.all([first, second]);

        expect(held.calls()).toBe(1);
        expect(results[0].metadata).toStrictEqual(metadata());
        expect(results[1].metadata).toStrictEqual(metadata());
      });

      it("gives a caller that overlaps a failed load that load's error, and loads again for a later call [contract:discovery-cache/gives-overlapping-caller-failed-loads]", async () => {
        const held = heldLoad(() => {
          throw new Error("issuer unreachable");
        });

        const first = cache.resolve(ISSUER, held.load);
        await held.started;
        const second = cache.resolve(ISSUER, held.load);
        await settle();
        held.release();
        const results = await Promise.allSettled([first, second]);

        expect(held.calls()).toBe(1);
        for (const result of results) {
          expect(result).toMatchObject({
            status: "rejected",
            reason: { message: "issuer unreachable" },
          });
        }

        let laterCalls = 0;
        const later = await cache.resolve(ISSUER, () => {
          laterCalls++;
          return Promise.resolve(metadata());
        });
        expect(laterCalls).toBe(1);
        expect(later.metadata).toStrictEqual(metadata());
      });

      it("keeps the shared load for its first caller when a follower stops waiting [contract:discovery-cache/cancelling-follower-preserves-load]", async () => {
        const held = heldLoad(metadata);

        const first = cache.resolve(ISSUER, held.load);
        await held.started;
        const follower = cache.resolve(ISSUER, held.load);
        const withdraw = Promise.withResolvers<"withdrawn">();
        const followerWait = Promise.race([follower, withdraw.promise]);
        await settle();
        expect(
          held.calls(),
          "the follower must join the held load, not start its own",
        ).toBe(1);
        withdraw.resolve("withdrawn");
        expect(await followerWait).toBe("withdrawn");
        held.release();

        const [owner, abandoned] = await Promise.all([first, follower]);
        expect(owner.metadata).toStrictEqual(metadata());
        expect(abandoned.metadata).toStrictEqual(metadata());
        const later = await cache.resolve(ISSUER, held.load);
        expect(
          held.calls(),
          "a later lookup must hit the cache, leaving one load in total",
        ).toBe(1);
        expect(later.metadata).toStrictEqual(metadata());
      });
    } else {
      it.skip("loads are not coalesced: callers overlapping one cold issuer each load, and can get different results (coalescesLoads: false) [contract:discovery-cache/loads-not-coalesced-overlapping-callers]", () => {});
    }
  });
}
