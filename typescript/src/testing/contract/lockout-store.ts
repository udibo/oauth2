/**
 * Contract test suite for {@link LockoutStore} implementations — the
 * per-account failure counter behind `DefaultAccountLockout`.
 *
 * `DefaultAccountLockout` counts each sign-in attempt with `increment` before its
 * password is checked, and admits the attempt only on the count `increment`
 * returns. A store that lets concurrent attempts share a count admits one extra
 * guess for every attempt sharing it: the brute-force floor the lockout is
 * meant to be moves up by however many attempts an attacker can land at once.
 *
 * @example Verify a database-backed store
 * ```ts
 * import { runLockoutStoreContractTests } from "@udibo/oauth2/testing/contract";
 * import type { LockoutStore } from "@udibo/oauth2/identity";
 *
 * declare function freshLockoutStore(): Promise<LockoutStore>;
 *
 * runLockoutStoreContractTests({
 *   describeName: "DrizzleLockoutStore satisfies LockoutStore contract",
 *   makeStore: freshLockoutStore,
 * });
 * ```
 *
 * @module
 */

import "../_secret-equality.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import { beforeEach, describe, expect, it } from "vitest";
import type { LockoutStore } from "../../identity/lockout.ts";

/** Options for {@link runLockoutStoreContractTests}. */
export interface LockoutStoreContractOptions {
  /**
   * Returns a fresh, empty store for each test. Isolation is required — a
   * failure count surviving into the next test shifts every count the suite
   * asserts.
   */
  makeStore(): Promise<LockoutStore> | LockoutStore;
  /**
   * The account the cases act on, in your application's id format. A store
   * that keeps the count on the user's own row needs it to name a user that
   * exists. Defaults to `"user-1"`.
   */
  userId?: string;
  /**
   * A second account, distinct from {@link LockoutStoreContractOptions.userId},
   * whose count must stay apart from the first. Defaults to `"user-2"`.
   */
  otherUserId?: string;
  /**
   * Overrides the name passed to the outer `describe` block. Defaults to
   * `"LockoutStore contract"`.
   */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

/**
 * Runs the {@link LockoutStore} contract suite. Call it from your own test
 * file — it registers `describe` / `it` blocks the test runner picks up.
 *
 * `now` is passed explicitly on every call, so the lock-expiry cases are
 * clock-free and never need a timer.
 */
export function runLockoutStoreContractTests(
  options: LockoutStoreContractOptions,
): void {
  const clock = options.clock ?? systemClock;
  const USER = options.userId ?? "user-1";
  const OTHER_USER = options.otherUserId ?? "user-2";

  describe(options.describeName ?? "LockoutStore contract", () => {
    let store: LockoutStore;
    let now: number;

    beforeEach(async () => {
      store = await options.makeStore();
      now = clock.now();
    });

    describe("get", () => {
      it("returns undefined for an account with no record [contract:lockout-store/get/returns-undefined-account-no-record]", async () => {
        expect(await store.get(USER, now)).toBe(undefined);
      });
    });

    describe("increment", () => {
      it("records the first failure as one [contract:lockout-store/increment/records-first-failure]", async () => {
        const result = await store.increment(USER, now);
        expect(result.failures).toStrictEqual(1);
        expect(result.lockedUntilMs).toBe(undefined);
        expect((await store.get(USER, now))?.failures).toStrictEqual(1);
      });

      it("adds one failure per call [contract:lockout-store/increment/adds-failure-per-call]", async () => {
        await store.increment(USER, now);
        await store.increment(USER, now);
        expect((await store.increment(USER, now)).failures).toStrictEqual(3);
      });

      it("counts each account on its own [contract:lockout-store/increment/counts-each-account-own]", async () => {
        await store.increment(USER, now);
        await store.increment(USER, now);
        expect((await store.increment(OTHER_USER, now)).failures).toStrictEqual(
          1,
        );
      });

      it("keeps an active lock while counting the failure [contract:lockout-store/increment/keeps-active-lock-counting-failure]", async () => {
        const lockedUntil = now + 60_000;
        await store.set(USER, { failures: 10, lockedUntilMs: lockedUntil });
        const result = await store.increment(USER, now);
        expect(result.failures).toStrictEqual(11);
        expect(
          result.lockedUntilMs,
          "a failed attempt against a locked account must not extend or drop " +
            "the lock the store is holding",
        ).toBe(lockedUntil);
      });

      it("starts a fresh count once the lock has expired [contract:lockout-store/increment/starts-fresh-count-once-lock]", async () => {
        await store.set(USER, { failures: 10, lockedUntilMs: now - 1 });
        const result = await store.increment(USER, now);
        expect(result.failures).toStrictEqual(1);
        expect(
          result.lockedUntilMs,
          "an expired lock must be dropped, not carried into the next window",
        ).toBe(undefined);
      });

      it("gives every concurrent failure its own count [contract:lockout-store/increment/gives-every-concurrent-failure-own]", async () => {
        const results = await Promise.all(
          Array.from({ length: 5 }, () => store.increment(USER, now)),
        );
        expect(
          results.map((result) => result.failures).sort((a, b) => a - b),
          "sign-in is admitted on the returned count — concurrent attempts " +
            "sharing a count each get another guess past the threshold",
        ).toStrictEqual([1, 2, 3, 4, 5]);
        expect((await store.get(USER, now))?.failures).toStrictEqual(5);
      });

      it("gives every concurrent attempt against an active lock its own count [contract:lockout-store/increment/gives-every-concurrent-attempt-against]", async () => {
        const lockedUntil = now + 60_000;
        await store.set(USER, { failures: 3, lockedUntilMs: lockedUntil });
        const results = await Promise.all(
          Array.from({ length: 4 }, () => store.increment(USER, now)),
        );
        expect(
          results.map((result) => result.failures).sort((a, b) => a - b),
        ).toStrictEqual([4, 5, 6, 7]);
        expect(
          results.map((result) => result.lockedUntilMs),
          "every attempt counted during the lock must see it, or one is " +
            "admitted to the password check",
        ).toStrictEqual([lockedUntil, lockedUntil, lockedUntil, lockedUntil]);
      });
    });

    describe("set", () => {
      it("persists the record as given [contract:lockout-store/set/persists-record-given]", async () => {
        const lockedUntil = now + 60_000;
        await store.set(USER, { failures: 10, lockedUntilMs: lockedUntil });
        const record = await store.get(USER, now);
        expect(record?.failures).toStrictEqual(10);
        expect(record?.lockedUntilMs).toBe(lockedUntil);
      });

      it("replaces a record that was already there [contract:lockout-store/set/replaces-record-was-already-there]", async () => {
        await store.increment(USER, now);
        await store.set(USER, { failures: 4 });
        const record = await store.get(USER, now);
        expect(record?.failures).toStrictEqual(4);
        expect(record?.lockedUntilMs).toBe(undefined);
      });
    });

    describe("lock", () => {
      it("locks the account while its count stands, keeping the count [contract:lockout-store/lock/locks-account-count-stands-keeping]", async () => {
        for (let i = 0; i < 3; i++) await store.increment(USER, now);
        const lockedUntil = now + 60_000;
        expect(
          await store.lock(
            USER,
            { failures: 3, lockedUntilMs: lockedUntil },
            now,
          ),
        ).toBe(lockedUntil);
        const record = await store.get(USER, now);
        expect(record?.failures).toStrictEqual(3);
        expect(record?.lockedUntilMs).toBe(lockedUntil);
      });

      it("locks when later attempts counted past the lock's own count [contract:lockout-store/lock/locks-later-attempts-counted-past]", async () => {
        for (let i = 0; i < 5; i++) await store.increment(USER, now);
        expect(
          await store.lock(
            USER,
            { failures: 3, lockedUntilMs: now + 60_000 },
            now,
          ),
        ).toBe(now + 60_000);
        expect((await store.get(USER, now))?.failures).toStrictEqual(5);
      });

      it("leaves an active lock's end alone and reports it [contract:lockout-store/lock/leaves-active-locks-end-alone]", async () => {
        for (let i = 0; i < 4; i++) await store.increment(USER, now);
        const lockedUntil = now + 60_000;
        await store.lock(
          USER,
          { failures: 3, lockedUntilMs: lockedUntil },
          now,
        );
        expect(
          await store.lock(
            USER,
            { failures: 4, lockedUntilMs: lockedUntil + 1 },
            now + 1,
          ),
          "a later over-budget attempt must learn the end already in force, " +
            "not move it past the one the lockout event reported",
        ).toBe(lockedUntil);
        expect((await store.get(USER, now + 1))?.lockedUntilMs).toBe(
          lockedUntil,
        );
      });

      it("gives concurrent locks one end [contract:lockout-store/lock/gives-concurrent-locks-end]", async () => {
        for (let i = 0; i < 6; i++) await store.increment(USER, now);
        const lock = store.lock.bind(store);
        const ends = await Promise.all(
          [0, 1, 2, 3].map((offset) =>
            lock(
              USER,
              { failures: 3 + offset, lockedUntilMs: now + 60_000 + offset },
              now + offset,
            ),
          ),
        );
        const stored = (await store.get(USER, now + 3))?.lockedUntilMs;
        expect(typeof stored).toBe("number");
        expect(
          ends,
          "a read then a write lets one lock overwrite another's end",
        ).toStrictEqual([stored, stored, stored, stored]);
      });

      it("replaces a lock that has expired [contract:lockout-store/lock/replaces-lock-has-expired]", async () => {
        await store.set(USER, { failures: 3, lockedUntilMs: now - 1 });
        const lockedUntil = now + 60_000;
        expect(
          await store.lock(
            USER,
            { failures: 3, lockedUntilMs: lockedUntil },
            now,
          ),
        ).toBe(lockedUntil);
        expect((await store.get(USER, now))?.lockedUntilMs).toBe(lockedUntil);
      });

      it("refuses once the account was cleared [contract:lockout-store/lock/refuses-once-account-was-cleared]", async () => {
        for (let i = 0; i < 3; i++) await store.increment(USER, now);
        await store.clear(USER);
        expect(
          await store.lock(
            USER,
            { failures: 3, lockedUntilMs: now + 60_000 },
            now,
          ),
          "a lock computed before a successful sign-in must not land after it",
        ).toBe(undefined);
        expect(await store.get(USER, now)).toBe(undefined);
      });

      it("refuses once a fresh count started below the lock's count [contract:lockout-store/lock/refuses-once-fresh-count-started]", async () => {
        for (let i = 0; i < 3; i++) await store.increment(USER, now);
        await store.clear(USER);
        await store.increment(USER, now);
        expect(
          await store.lock(
            USER,
            { failures: 3, lockedUntilMs: now + 60_000 },
            now,
          ),
        ).toBe(undefined);
        const record = await store.get(USER, now);
        expect(record?.failures).toStrictEqual(1);
        expect(record?.lockedUntilMs).toBe(undefined);
      });

      it("locks only the account it is given [contract:lockout-store/lock/locks-only-account-given]", async () => {
        for (let i = 0; i < 3; i++) await store.increment(USER, now);
        await store.increment(OTHER_USER, now);
        await store.lock(
          USER,
          { failures: 3, lockedUntilMs: now + 60_000 },
          now,
        );
        expect((await store.get(OTHER_USER, now))?.lockedUntilMs).toBe(
          undefined,
        );
      });
    });

    describe("release", () => {
      const MAX_ATTEMPTS = 3;

      it("takes back one counted attempt [contract:lockout-store/release/takes-back-counted-attempt]", async () => {
        await store.increment(USER, now);
        await store.increment(USER, now);
        await store.release(USER, MAX_ATTEMPTS, now);
        expect((await store.get(USER, now))?.failures).toStrictEqual(1);
        expect((await store.increment(USER, now)).failures).toStrictEqual(2);
      });

      it("leaves no count behind for the last attempt [contract:lockout-store/release/leaves-no-count-behind-last]", async () => {
        await store.increment(USER, now);
        await store.release(USER, MAX_ATTEMPTS, now);
        expect((await store.get(USER, now))?.failures ?? 0).toStrictEqual(0);
        expect((await store.increment(USER, now)).failures).toStrictEqual(1);
      });

      it("never takes the count below zero [contract:lockout-store/release/never-takes-count-below-zero]", async () => {
        await store.release(USER, MAX_ATTEMPTS, now);
        await store.release(USER, MAX_ATTEMPTS, now);
        expect((await store.get(USER, now))?.failures ?? 0).toStrictEqual(0);
        expect((await store.increment(USER, now)).failures).toStrictEqual(1);
      });

      it("drops the lock once the count falls below maxAttempts [contract:lockout-store/release/drops-lock-once-count-falls]", async () => {
        await store.set(USER, {
          failures: MAX_ATTEMPTS,
          lockedUntilMs: now + 60_000,
        });
        await store.release(USER, MAX_ATTEMPTS, now);
        const record = await store.get(USER, now);
        expect(record?.failures).toStrictEqual(MAX_ATTEMPTS - 1);
        expect(
          record?.lockedUntilMs,
          "a lock the counted attempts no longer reach must not stand",
        ).toBe(undefined);
      });

      it("keeps the lock while the count still reaches maxAttempts [contract:lockout-store/release/keeps-lock-count-still-reaches]", async () => {
        const lockedUntil = now + 60_000;
        await store.set(USER, {
          failures: MAX_ATTEMPTS + 1,
          lockedUntilMs: lockedUntil,
        });
        await store.release(USER, MAX_ATTEMPTS, now);
        const record = await store.get(USER, now);
        expect(record?.failures).toStrictEqual(MAX_ATTEMPTS);
        expect(record?.lockedUntilMs).toBe(lockedUntil);
      });

      it("takes back exactly one attempt per release among concurrent attempts [contract:lockout-store/release/takes-back-exactly-attempt-per]", async () => {
        for (let i = 0; i < 5; i++) await store.increment(USER, now);
        const release = store.release.bind(store);
        await Promise.all([
          ...Array.from({ length: 3 }, () => release(USER, 100, now)),
          ...Array.from({ length: 3 }, () => store.increment(USER, now)),
        ]);
        expect(
          (await store.get(USER, now))?.failures,
          "a read-modify-write lets a release overwrite a concurrent " +
            "attempt's count",
        ).toStrictEqual(5);
      });

      it("takes back one attempt per concurrent release [contract:lockout-store/release/takes-back-attempt-per-concurrent]", async () => {
        for (let i = 0; i < 5; i++) await store.increment(USER, now);
        const release = store.release.bind(store);
        await Promise.all(
          Array.from({ length: 3 }, () => release(USER, 100, now)),
        );
        expect(
          (await store.get(USER, now))?.failures,
          "a read-modify-write lets concurrent releases share one decrement",
        ).toStrictEqual(2);
      });

      it("leaves a record whose lock has expired as it is [contract:lockout-store/release/leaves-record-whose-lock-has]", async () => {
        await store.set(USER, {
          failures: MAX_ATTEMPTS,
          lockedUntilMs: now - 1,
        });
        await store.release(USER, MAX_ATTEMPTS, now);
        expect(
          (await store.increment(USER, now)).failures,
          "the expired lock's window is over, so the next attempt starts a " +
            "fresh count",
        ).toStrictEqual(1);
      });

      it("releases only the account it is given [contract:lockout-store/release/releases-only-account-given]", async () => {
        await store.increment(USER, now);
        await store.increment(OTHER_USER, now);
        await store.release(USER, MAX_ATTEMPTS, now);
        expect((await store.get(OTHER_USER, now))?.failures).toStrictEqual(1);
      });
    });

    describe("clear", () => {
      it("drops the account's failures and lock [contract:lockout-store/clear/drops-accounts-failures-lock]", async () => {
        await store.set(USER, { failures: 10, lockedUntilMs: now + 60_000 });
        await store.clear(USER);
        expect(await store.get(USER, now)).toBe(undefined);
        expect((await store.increment(USER, now)).failures).toStrictEqual(1);
      });

      it("clears only the account it is given [contract:lockout-store/clear/clears-only-account-given]", async () => {
        await store.increment(USER, now);
        await store.increment(OTHER_USER, now);
        await store.clear(USER);
        expect((await store.get(OTHER_USER, now))?.failures).toStrictEqual(1);
      });

      it("is a no-op for an account with no record [contract:lockout-store/clear/no-op-account-no-record]", async () => {
        await store.clear(USER);
        expect(await store.get(USER, now)).toBe(undefined);
      });
    });
  });
}
