/**
 * Contract test suite for {@link MfaStore} implementations.
 *
 * `MfaService` leans on three store methods for its concurrency guarantees —
 * `activateTotp` (compare-and-swap on the pending secret), `advanceLastStep`
 * (monotonic replay guard), and `consumeRecoveryHash` (single-use recovery
 * codes). This suite checks each of them with concurrent calls, so a
 * read-modify-write implementation fails here instead of silently letting two
 * requests spend one recovery code.
 *
 * @example Verify a database-backed store
 * ```ts
 * import { runMfaStoreContractTests } from "@udibo/oauth2/testing/contract";
 * import type { MfaStore } from "@udibo/oauth2/identity/mfa";
 *
 * declare function freshMfaStore(): Promise<MfaStore>;
 *
 * runMfaStoreContractTests({
 *   describeName: "DrizzleMfaStore satisfies MfaStore contract",
 *   makeStore: freshMfaStore,
 * });
 * ```
 *
 * @module
 */

import "../_secret-equality.ts";
import { beforeEach, describe, expect, it } from "vitest";
import type { MfaStore } from "../../identity/mfa/service.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/** Options for {@link runMfaStoreContractTests}. */
export interface MfaStoreContractOptions {
  /**
   * Returns a fresh, empty store for each test. Isolation is required — a
   * recovery hash left behind by one test makes the single-use checks
   * meaningless.
   */
  makeStore(): Promise<MfaStore> | MfaStore;
  /**
   * The user the cases act on, in your application's id format. A store whose
   * rows reference a users table needs it to name a user that exists. Defaults
   * to `"user-1"`.
   */
  userId?: string;
  /**
   * A second user, distinct from {@link MfaStoreContractOptions.userId}, whose
   * records must stay apart from the first. Defaults to `"user-2"`.
   */
  otherUserId?: string;
  /**
   * Overrides the name passed to the outer `describe` block. Defaults to
   * `"MfaStore contract"`.
   */
  describeName?: string;
}

const SECRET_A = "AAAAAAAAAAAAAAAA";
const SECRET_B = "BBBBBBBBBBBBBBBB";

function countTrue(results: boolean[]): number {
  return results.filter((result) => result).length;
}

/**
 * Runs the {@link MfaStore} contract suite. Call it from your own test file —
 * it registers `describe` / `it` blocks the test runner picks up.
 *
 * The atomicity cases issue overlapping calls — eight on one key where only one
 * may win — and assert the outcome a conditional write produces. An
 * implementation that reads, then awaits, then writes fails them in practice,
 * which is the point: the same store passes every sequential check. A race is
 * probabilistic, so a lucky interleaving can still pass a single run.
 */
export function runMfaStoreContractTests(
  options: MfaStoreContractOptions,
): void {
  const USER = options.userId ?? "user-1";
  const OTHER_USER = options.otherUserId ?? "user-2";

  describe(options.describeName ?? "MfaStore contract", () => {
    let store: MfaStore;

    beforeEach(async () => {
      store = await options.makeStore();
    });

    describe("getTotp / setPendingTotp", () => {
      it("returns undefined for a user with no record [contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record]", async () => {
        expect(await store.getTotp(USER)).toBe(undefined);
      });

      it("stores a pending secret without activating it [contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        const record = await store.getTotp(USER);
        expect(record?.pendingSecretBase32?.expose()).toStrictEqual(SECRET_A);
        expect(record?.secretBase32).toBe(undefined);
      });

      it("replaces a previous pending secret [contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        await store.setPendingTotp(USER, SECRET_B);
        const record = await store.getTotp(USER);
        expect(record?.pendingSecretBase32?.expose()).toStrictEqual(SECRET_B);
      });

      it("keeps an active credential when a new enrollment starts [contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        await store.activateTotp(USER, SECRET_A, 100);
        await store.setPendingTotp(USER, SECRET_B);
        const record = await store.getTotp(USER);
        expect(record?.secretBase32?.expose()).toStrictEqual(SECRET_A);
        expect(record?.lastStep).toStrictEqual(100);
        expect(record?.pendingSecretBase32?.expose()).toStrictEqual(SECRET_B);
      });

      it("keeps each user's record separate [contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        expect(await store.getTotp(OTHER_USER)).toBe(undefined);
      });
    });

    describe("activateTotp", () => {
      it("promotes the matching pending secret and clears it [contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        expect(await store.activateTotp(USER, SECRET_A, 42)).toBe(true);
        const record = await store.getTotp(USER);
        expect(record?.secretBase32?.expose()).toStrictEqual(SECRET_A);
        expect(record?.lastStep).toStrictEqual(42);
        expect(record?.pendingSecretBase32).toBe(undefined);
      });

      it("refuses when the user has no pending secret [contract:mfa-store/activatetotp/refuses-user-has-no-pending]", async () => {
        expect(await store.activateTotp(USER, SECRET_A, 42)).toBe(false);
        expect(await store.getTotp(USER)).toBe(undefined);
      });

      it("refuses a secret a newer enrollment replaced, changing nothing [contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        await store.setPendingTotp(USER, SECRET_B);
        expect(await store.activateTotp(USER, SECRET_A, 42)).toBe(false);
        const record = await store.getTotp(USER);
        expect(record?.secretBase32).toBe(undefined);
        expect(record?.pendingSecretBase32?.expose()).toStrictEqual(SECRET_B);
      });

      it(`activates for exactly one of ${CONCURRENT_CALLERS} concurrent confirmations [contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations]`, async () => {
        await store.setPendingTotp(USER, SECRET_A);
        const results = await race((caller) =>
          store.activateTotp(USER, SECRET_A, 10 + caller),
        );
        expect(
          countTrue(results),
          "the pending secret must be claimable once — a second concurrent " +
            "confirmation finds it already spent",
        ).toBe(1);
        const record = await store.getTotp(USER);
        expect(record?.secretBase32?.expose()).toStrictEqual(SECRET_A);
        expect(record?.pendingSecretBase32).toBe(undefined);
      });

      it("activates for exactly one of two concurrent enrollments [contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments]", async () => {
        await store.setPendingTotp(USER, SECRET_B);
        const results = await Promise.all([
          store.activateTotp(USER, SECRET_A, 10),
          store.activateTotp(USER, SECRET_B, 20),
        ]);
        expect(countTrue(results)).toBe(1);
        const record = await store.getTotp(USER);
        expect(
          record?.secretBase32?.expose(),
          "only the secret that was actually pending may become active",
        ).toStrictEqual(SECRET_B);
      });
    });

    describe("clearTotp", () => {
      it("removes the active credential and any pending secret [contract:mfa-store/cleartotp/removes-active-credential-any-pending]", async () => {
        await store.setPendingTotp(USER, SECRET_A);
        await store.activateTotp(USER, SECRET_A, 5);
        await store.setPendingTotp(USER, SECRET_B);
        await store.clearTotp(USER);
        expect(await store.getTotp(USER)).toBe(undefined);
      });

      it("is a no-op for a user with no record [contract:mfa-store/cleartotp/no-op-user-no-record]", async () => {
        await store.clearTotp(USER);
        expect(await store.getTotp(USER)).toBe(undefined);
      });
    });

    describe("advanceLastStep", () => {
      beforeEach(async () => {
        await store.setPendingTotp(USER, SECRET_A);
        await store.activateTotp(USER, SECRET_A, 100);
      });

      it("advances to a higher step [contract:mfa-store/advancelaststep/advances-higher-step]", async () => {
        expect(await store.advanceLastStep(USER, 101)).toBe(true);
        expect((await store.getTotp(USER))?.lastStep).toStrictEqual(101);
      });

      it("refuses the step already spent [contract:mfa-store/advancelaststep/refuses-step-already-spent]", async () => {
        expect(await store.advanceLastStep(USER, 100)).toBe(false);
        expect((await store.getTotp(USER))?.lastStep).toStrictEqual(100);
      });

      it("refuses an earlier step, leaving the guard where it was [contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard]", async () => {
        expect(await store.advanceLastStep(USER, 99)).toBe(false);
        expect((await store.getTotp(USER))?.lastStep).toStrictEqual(100);
      });

      it("refuses for a user with no record [contract:mfa-store/advancelaststep/refuses-user-no-record]", async () => {
        expect(await store.advanceLastStep(OTHER_USER, 1)).toBe(false);
      });

      it(`admits exactly one of ${CONCURRENT_CALLERS} concurrent claims on the same step [contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims]`, async () => {
        const results = await race(() => store.advanceLastStep(USER, 101));
        expect(
          countTrue(results),
          "a time step is spendable once — the loser must read as a replay",
        ).toBe(1);
        expect((await store.getTotp(USER))?.lastStep).toStrictEqual(101);
      });

      it("never regresses under concurrent claims on different steps [contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims]", async () => {
        await Promise.all([
          store.advanceLastStep(USER, 105),
          store.advanceLastStep(USER, 101),
        ]);
        expect(
          (await store.getTotp(USER))?.lastStep,
          "the highest accepted step must survive a concurrent lower one",
        ).toStrictEqual(105);
      });
    });

    describe("recovery hashes for a user without a credential", () => {
      it("reads none and redeems none [contract:mfa-store/recovery-hashes-user/reads-none-redeems-none]", async () => {
        expect(await store.getRecoveryHashes(OTHER_USER)).toStrictEqual([]);
        expect(await store.consumeRecoveryHash(OTHER_USER, "h1")).toBe(false);
      });
    });

    describe("recovery hashes", () => {
      beforeEach(async () => {
        for (const user of [USER, OTHER_USER]) {
          await store.setPendingTotp(user, SECRET_A);
          await store.activateTotp(user, SECRET_A, 1);
        }
      });

      it("returns an empty list for a user with none [contract:mfa-store/recovery-hashes/returns-empty-list-user-none]", async () => {
        expect(await store.getRecoveryHashes(USER)).toStrictEqual([]);
      });

      it("replaces the stored set exactly [contract:mfa-store/recovery-hashes/replaces-stored-set-exactly]", async () => {
        await store.setRecoveryHashes(USER, ["h1", "h2", "h3"]);
        expect([...(await store.getRecoveryHashes(USER))].sort()).toStrictEqual(
          ["h1", "h2", "h3"],
        );
        await store.setRecoveryHashes(USER, ["h4"]);
        expect(await store.getRecoveryHashes(USER)).toStrictEqual(["h4"]);
      });

      it("clears the set when given an empty list [contract:mfa-store/recovery-hashes/clears-set-given-empty-list]", async () => {
        await store.setRecoveryHashes(USER, ["h1"]);
        await store.setRecoveryHashes(USER, []);
        expect(await store.getRecoveryHashes(USER)).toStrictEqual([]);
      });

      it("keeps each user's codes separate [contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate]", async () => {
        await store.setRecoveryHashes(USER, ["h1"]);
        expect(await store.getRecoveryHashes(OTHER_USER)).toStrictEqual([]);
        expect(await store.consumeRecoveryHash(OTHER_USER, "h1")).toBe(false);
        expect(await store.getRecoveryHashes(USER)).toStrictEqual(["h1"]);
      });

      it("burns a consumed hash and refuses it afterwards [contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards]", async () => {
        await store.setRecoveryHashes(USER, ["h1", "h2"]);
        expect(await store.consumeRecoveryHash(USER, "h1")).toBe(true);
        expect(await store.consumeRecoveryHash(USER, "h1")).toBe(false);
        expect(await store.getRecoveryHashes(USER)).toStrictEqual(["h2"]);
      });

      it("refuses a hash that was never stored [contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored]", async () => {
        await store.setRecoveryHashes(USER, ["h1"]);
        expect(await store.consumeRecoveryHash(USER, "nope")).toBe(false);
        expect(await store.getRecoveryHashes(USER)).toStrictEqual(["h1"]);
      });

      it(`burns a code for exactly one of ${CONCURRENT_CALLERS} concurrent redemptions [contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent]`, async () => {
        await store.setRecoveryHashes(USER, ["h1", "h2"]);
        const results = await race(() => store.consumeRecoveryHash(USER, "h1"));
        expect(
          countTrue(results),
          "a recovery code is single-use — requests racing one code must " +
            "not each be told they redeemed it",
        ).toBe(1);
        expect(await store.getRecoveryHashes(USER)).toStrictEqual(["h2"]);
      });

      it("burns both codes when two different ones are redeemed concurrently [contract:mfa-store/recovery-hashes/burns-both-codes-two-different]", async () => {
        await store.setRecoveryHashes(USER, ["h1", "h2", "h3"]);
        const results = await Promise.all([
          store.consumeRecoveryHash(USER, "h1"),
          store.consumeRecoveryHash(USER, "h2"),
        ]);
        expect(countTrue(results)).toBe(2);
        expect(
          await store.getRecoveryHashes(USER),
          "neither deletion may be lost to the other's stale read",
        ).toStrictEqual(["h3"]);
      });
    });
  });
}
