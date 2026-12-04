/**
 * Contract test suite for {@link TokenFlowStore} implementations — the storage
 * behind verification links, password-reset links, and magic links.
 *
 * The load-bearing method is `markConsumed`: it is what makes a link
 * single-use, and only a conditional write survives concurrent requests
 * redeeming one link. This suite races eight of them on one link.
 *
 * The optional `replacePending` cases run when the store implements it and
 * are skipped, with a note naming the gap, when it does not.
 *
 * @example Verify a database-backed store
 * ```ts
 * import { runTokenFlowStoreContractTests } from "@udibo/oauth2/testing/contract";
 * import type { TokenFlowStore } from "@udibo/oauth2/identity";
 *
 * declare function freshTokenFlowStore(): Promise<TokenFlowStore>;
 *
 * runTokenFlowStoreContractTests({
 *   describeName: "DrizzleTokenFlowStore satisfies TokenFlowStore contract",
 *   makeStore: freshTokenFlowStore,
 * });
 * ```
 *
 * @module
 */

import { assert, beforeEach, describe, expect, it } from "vitest";
import type {
  TokenFlowRecord,
  TokenFlowStore,
} from "../../identity/token-flow.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/** Options for {@link runTokenFlowStoreContractTests}. */
export interface TokenFlowStoreContractOptions {
  /**
   * Returns a fresh, empty store for each test. Isolation is required — a
   * record surviving into the next test makes the single-use checks
   * meaningless.
   */
  makeStore(): Promise<TokenFlowStore> | TokenFlowStore;
  /**
   * Set to `false` when the store deliberately omits the optional
   * {@link TokenFlowStore.deleteBySubject}. The suite then registers an ignored
   * case naming what is not covered — outstanding links stay redeemable until
   * they expire — instead of passing in silence. Defaults to `true`, so a store
   * that meant to implement it and does not fails loudly.
   */
  deleteBySubject?: boolean;
  /**
   * Set to `true` to require the optional
   * {@link TokenFlowStore.replacePending}: the suite then fails a store that
   * does not implement it. Left unset, the `replacePending` cases run when the
   * store implements it and are skipped with a note when it does not.
   */
  replacePending?: boolean;
  /**
   * The subject the cases issue tokens for, in your application's id format. A
   * store whose rows reference a users table needs it to name a user that
   * exists. Defaults to `"user-1"`.
   */
  subject?: string;
  /**
   * A second subject, distinct from
   * {@link TokenFlowStoreContractOptions.subject}, whose tokens must survive
   * operations on the first. Defaults to `"user-2"`.
   */
  otherSubject?: string;
  /**
   * Overrides the name passed to the outer `describe` block. Defaults to
   * `"TokenFlowStore contract"`.
   */
  describeName?: string;
}

const PURPOSE = "password-reset";
const OTHER_PURPOSE = "email-verification";

function countTrue(results: boolean[]): number {
  return results.filter((result) => result).length;
}

/**
 * Runs the {@link TokenFlowStore} contract suite. Call it from your own test
 * file — it registers `describe` / `it` blocks the test runner picks up.
 *
 * Token hashes are unique to each test, so a store whose hash column is unique
 * across tenants or test files never collides with an earlier run's rows.
 *
 * The concurrency cases redeem one token from eight callers at once. A store
 * that reads, awaits, then writes hands the token to more than one of them and
 * fails in practice — a race is probabilistic, so a lucky interleaving can
 * still pass a single run.
 */
export function runTokenFlowStoreContractTests(
  options: TokenFlowStoreContractOptions,
): void {
  const expectDeleteBySubject = options.deleteBySubject ?? true;
  const SUBJECT = options.subject ?? "user-1";
  const OTHER_SUBJECT = options.otherSubject ?? "user-2";

  describe(options.describeName ?? "TokenFlowStore contract", () => {
    let store: TokenFlowStore;
    let testId: string;

    function hash(name: string): string {
      return `hash-${name}-${testId}`;
    }

    function record(
      overrides: Partial<TokenFlowRecord> & { tokenHash: string },
    ): TokenFlowRecord {
      const now = Date.now();
      return {
        purpose: PURPOSE,
        subject: SUBJECT,
        expiresAt: now + 60_000,
        createdAt: now,
        ...overrides,
      };
    }

    beforeEach(async () => {
      testId = crypto.randomUUID();
      store = await options.makeStore();
    });

    describe("save / get", () => {
      it("returns null for an unknown token hash [contract:token-flow-store/save-get/returns-null-unknown-token-hash]", async () => {
        expect(await store.get(hash("unknown"))).toBe(null);
      });

      it("round-trips every field of a saved record [contract:token-flow-store/save-get/round-trips-every-field-saved]", async () => {
        const saved = record({
          tokenHash: hash("1"),
          data: {
            email: "user@example.com",
            binding: "a-sign-in-link-binding",
            nested: { list: [1, "two"] },
          },
        });
        await store.save(saved);
        const fetched = await store.get(hash("1"));
        assert(fetched !== null, "a saved record must be readable back");
        expect(fetched.purpose).toStrictEqual(saved.purpose);
        expect(fetched.subject).toStrictEqual(saved.subject);
        expect(fetched.data).toStrictEqual(saved.data);
        expect(fetched.expiresAt).toBe(saved.expiresAt);
        expect(fetched.createdAt).toBe(saved.createdAt);
        expect(fetched.consumedAt).toBe(undefined);
      });

      it("returns an expired record rather than hiding it [contract:token-flow-store/save-get/returns-expired-record-rather-than]", async () => {
        await store.save(
          record({ tokenHash: hash("expired"), expiresAt: Date.now() - 1000 }),
        );
        const fetched = await store.get(hash("expired"));
        assert(
          fetched !== null,
          "expiry is the service's call — it reports `expired` distinctly " +
            "from `invalid`, which it cannot do if the store swallows the row",
        );
      });

      it("keeps records with different hashes independent [contract:token-flow-store/save-get/keeps-records-different-hashes-independent]", async () => {
        await store.save(record({ tokenHash: hash("1") }));
        await store.save(record({ tokenHash: hash("2") }));
        expect((await store.get(hash("1")))?.tokenHash).toBe(hash("1"));
        expect((await store.get(hash("2")))?.tokenHash).toBe(hash("2"));
      });
    });

    describe("markConsumed", () => {
      it("claims a live record and stamps it [contract:token-flow-store/markconsumed/claims-live-record-stamps]", async () => {
        await store.save(record({ tokenHash: hash("1") }));
        const consumedAt = Date.now();
        expect(await store.markConsumed(hash("1"), consumedAt)).toBe(true);
        expect((await store.get(hash("1")))?.consumedAt).toBe(consumedAt);
      });

      it("refuses a record already consumed, keeping the first stamp [contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping]", async () => {
        await store.save(record({ tokenHash: hash("1") }));
        const first = Date.now();
        await store.markConsumed(hash("1"), first);
        expect(await store.markConsumed(hash("1"), first + 5_000)).toBe(false);
        expect(
          (await store.get(hash("1")))?.consumedAt,
          "a losing claim must not overwrite the winner's record",
        ).toBe(first);
      });

      it("refuses an unknown token hash [contract:token-flow-store/markconsumed/refuses-unknown-token-hash]", async () => {
        expect(await store.markConsumed(hash("unknown"), Date.now())).toBe(
          false,
        );
      });

      it(`claims a token for exactly one of ${CONCURRENT_CALLERS} concurrent redemptions [contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent]`, async () => {
        await store.save(record({ tokenHash: hash("1") }));
        const now = Date.now();
        const results = await race((caller) =>
          store.markConsumed(hash("1"), now + caller),
        );
        expect(
          countTrue(results),
          "a link is single-use — requests racing one link must not each be " +
            "told they claimed it",
        ).toBe(1);
      });

      it("claims both tokens when two different ones are redeemed concurrently [contract:token-flow-store/markconsumed/claims-both-tokens-two-different]", async () => {
        await store.save(record({ tokenHash: hash("1") }));
        await store.save(record({ tokenHash: hash("2") }));
        const now = Date.now();
        const results = await Promise.all([
          store.markConsumed(hash("1"), now),
          store.markConsumed(hash("2"), now),
        ]);
        expect(countTrue(results)).toBe(2);
        assert(
          (await store.get(hash("1")))?.consumedAt !== undefined &&
            (await store.get(hash("2")))?.consumedAt !== undefined,
          "neither stamp may be lost to the other's stale read",
        );
      });
    });

    describe("replacePending (optional)", () => {
      const NOT_IMPLEMENTED =
        "replacePending is not implemented — TokenFlowService.create with " +
        "invalidateExisting deletes then saves, so concurrent requests can " +
        "each leave a live link";

      if (options.replacePending) {
        it("is implemented [contract:token-flow-store/replacepending/implemented]", () => {
          assert(
            typeof store.replacePending === "function",
            `${NOT_IMPLEMENTED}. Implement it, or drop \`replacePending: true\`.`,
          );
        });
      }

      it("replaces the pair's pending records with the new one [contract:token-flow-store/replacepending/replaces-pairs-pending-records-new]", async ({
        skip,
      }) => {
        if (!store.replacePending) return skip(NOT_IMPLEMENTED);
        await store.save(record({ tokenHash: hash("old") }));
        await store.replacePending(record({ tokenHash: hash("new") }));
        expect(await store.get(hash("old"))).toBe(null);
        expect((await store.get(hash("new")))?.tokenHash).toBe(hash("new"));
      });

      it("keeps consumed records, other subjects and other purposes [contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects]", async ({
        skip,
      }) => {
        if (!store.replacePending) return skip(NOT_IMPLEMENTED);
        await store.save(record({ tokenHash: hash("used") }));
        expect(await store.markConsumed(hash("used"), Date.now())).toBe(true);
        await store.save(
          record({ tokenHash: hash("other-subject"), subject: OTHER_SUBJECT }),
        );
        await store.save(
          record({ tokenHash: hash("other-purpose"), purpose: OTHER_PURPOSE }),
        );

        await store.replacePending(record({ tokenHash: hash("new") }));

        assert(
          (await store.get(hash("used")))?.consumedAt !== undefined,
          "a consumed record must survive so inspect() can answer `consumed`",
        );
        assert((await store.get(hash("other-subject"))) !== null);
        assert((await store.get(hash("other-purpose"))) !== null);
      });

      it(`leaves exactly one of ${CONCURRENT_CALLERS} concurrent replacements pending [contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements]`, async ({
        skip,
      }) => {
        if (!store.replacePending) return skip(NOT_IMPLEMENTED);
        const replace = store.replacePending.bind(store);
        await race((caller) =>
          replace(record({ tokenHash: hash(`racer-${caller}`) })),
        );
        const pending = [];
        for (let caller = 0; caller < CONCURRENT_CALLERS; caller++) {
          const stored = await store.get(hash(`racer-${caller}`));
          if (stored && stored.consumedAt === undefined) pending.push(stored);
        }
        expect(
          pending.length,
          "each replacement invalidates the others — interleaved deletes and " +
            "inserts leave several live links to one mailbox",
        ).toBe(1);
      });
    });

    if (expectDeleteBySubject) {
      describe("deleteBySubject", () => {
        it("is implemented [contract:token-flow-store/deletebysubject/implemented]", () => {
          assert(
            typeof store.deleteBySubject === "function",
            "deleteBySubject is optional, but without it " +
              "`TokenFlowService.invalidate` returns false and outstanding " +
              "links stay redeemable until they expire. Implement it, or pass " +
              "`deleteBySubject: false` to record the gap.",
          );
        });

        it("drops the pending tokens for one (purpose, subject) [contract:token-flow-store/deletebysubject/drops-pending-tokens]", async () => {
          await store.save(record({ tokenHash: hash("1") }));
          await store.save(record({ tokenHash: hash("2") }));
          await store.deleteBySubject!(PURPOSE, SUBJECT);
          expect(await store.get(hash("1"))).toBe(null);
          expect(await store.get(hash("2"))).toBe(null);
        });

        it("leaves other subjects and other purposes alone [contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes]", async () => {
          await store.save(record({ tokenHash: hash("mine") }));
          await store.save(
            record({
              tokenHash: hash("other-subject"),
              subject: OTHER_SUBJECT,
            }),
          );
          await store.save(
            record({
              tokenHash: hash("other-purpose"),
              purpose: OTHER_PURPOSE,
            }),
          );
          await store.deleteBySubject!(PURPOSE, SUBJECT);
          expect(await store.get(hash("mine"))).toBe(null);
          assert(
            (await store.get(hash("other-subject"))) !== null,
            "another subject's token must survive",
          );
          assert(
            (await store.get(hash("other-purpose"))) !== null,
            "the same subject's token for another purpose must survive",
          );
        });

        it("is a no-op when the pair has no tokens [contract:token-flow-store/deletebysubject/no-op-pair-has-no]", async () => {
          await store.save(record({ tokenHash: hash("1") }));
          await store.deleteBySubject!(PURPOSE, OTHER_SUBJECT);
          assert((await store.get(hash("1"))) !== null);
        });

        it("keeps an already-consumed record so it still reads as consumed [contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so]", async () => {
          await store.save(record({ tokenHash: hash("used") }));
          await store.save(record({ tokenHash: hash("pending") }));
          expect(await store.markConsumed(hash("used"), Date.now())).toBe(true);

          await store.deleteBySubject!(PURPOSE, SUBJECT);

          expect(
            await store.get(hash("pending")),
            "the pending token must be dropped",
          ).toBe(null);
          const used = await store.get(hash("used"));
          assert(
            used !== null,
            "a consumed record must survive so inspect() can answer " +
              "`consumed` rather than the generic `invalid`",
          );
          assert(
            used.consumedAt !== undefined,
            "the surviving record must still carry its consumedAt stamp",
          );
        });
      });
    } else {
      it.skip("deleteBySubject is not implemented — outstanding links stay redeemable until they expire (deleteBySubject: false) [contract:token-flow-store/deletebysubject-not-implemented-outstanding-links]", () => {});
    }
  });
}
