/**
 * Contract test suite for {@link AuthRequestStorage} implementations — the
 * short-lived map from an authorization request's `state` to the PKCE verifier
 * it was built with.
 *
 * The load-bearing method is `take`: `DirectClient` claims the
 * record with it before calling the token endpoint, so of two callbacks racing
 * on one `state` only one reaches it. Only an atomic read-and-remove survives
 * concurrent callers taking one record. This suite races eight of them on one
 * record.
 *
 * Every field of a record must come back as it was stored, `maxAgeSeconds: null`
 * included: a store that keeps only the fields it knows makes `HonoBff` check
 * a sign-in against the callback instance's options instead of the
 * `max_age` the sign-in was started with.
 *
 * @example Verify a Redis-backed store
 * ```ts
 * import { runAuthRequestStorageContractTests } from "@udibo/oauth2/testing/contract";
 * import type { AuthRequestStorage } from "@udibo/oauth2/client";
 *
 * declare function freshAuthRequestStorage(): Promise<AuthRequestStorage>;
 *
 * runAuthRequestStorageContractTests({
 *   describeName: "RedisAuthRequestStorage satisfies AuthRequestStorage contract",
 *   makeStore: freshAuthRequestStorage,
 * });
 * ```
 *
 * @example Verify a store shared between users, whose `clear()` removes only expired records
 * ```ts
 * import { runAuthRequestStorageContractTests } from "@udibo/oauth2/testing/contract";
 * import type { AuthRequestStorage } from "@udibo/oauth2/client";
 *
 * declare function freshSharedAuthRequestStorage(): Promise<AuthRequestStorage>;
 *
 * runAuthRequestStorageContractTests({
 *   describeName: "SharedAuthRequestStorage satisfies AuthRequestStorage contract",
 *   makeStore: freshSharedAuthRequestStorage,
 *   clear: "scoped",
 * });
 * ```
 *
 * @example Verify a database-backed store through independent connections
 * ```ts
 * import { runAuthRequestStorageContractTests } from "@udibo/oauth2/testing/contract";
 * import type { AuthRequestStorage } from "@udibo/oauth2/client";
 *
 * declare function freshDatabase(): Promise<string>;
 * declare function connect(url: string): Promise<AuthRequestStorage>;
 * declare function disconnect(store: AuthRequestStorage): Promise<void>;
 *
 * let url = "";
 * runAuthRequestStorageContractTests({
 *   describeName: "SqlAuthRequestStorage satisfies AuthRequestStorage contract",
 *   makeStore: async () => connect((url = await freshDatabase())),
 *   openHandle: () => connect(url),
 *   closeHandle: disconnect,
 * });
 * ```
 *
 * @module
 */

import { Secret } from "../../models/secret.ts";
import "../_secret-equality.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import { afterEach, assert, beforeEach, describe, expect, it } from "vitest";
import type {
  AuthRequestRecord,
  AuthRequestStorage,
} from "../../client/storage.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";
import { expectSecretFields, secretText } from "./_secret.ts";

/** Options for {@link runAuthRequestStorageContractTests}. */
export interface AuthRequestStorageContractOptions {
  /**
   * Returns a fresh, empty store for each test. Isolation is required — a
   * record surviving into the next test makes the single-use checks
   * meaningless.
   */
  makeStore(): Promise<AuthRequestStorage> | AuthRequestStorage;
  /**
   * Set to `false` when the store's {@link AuthRequestStorage.take} cannot be
   * atomic, as with a cookie each request reads and rewrites. The suite still
   * checks that `take` returns and removes a record, skips the concurrency
   * cases, and registers an ignored case naming what is not covered — two
   * callbacks racing on one `state` can both redeem it — instead of passing in
   * silence. Defaults to `true`, so a store that meant to be atomic and is not
   * fails loudly.
   */
  atomicTake?: boolean;
  /**
   * What the store's {@link AuthRequestStorage.clear} removes. Defaults to
   * `"all"`: every record, as a store private to one browser or session
   * does. Pass `"scoped"` for a store shared between users whose `clear()`
   * deliberately removes less — only expired records, say — because a
   * `DirectClient` clears it on every sign-out, and removing everything would
   * cancel other users' sign-ins still in progress. The suite then drops the
   * clear-everything case and instead requires that `clear()` leaves every
   * record still inside its lifetime readable and redeemable, and removes a
   * record created at the epoch (`createdAtMs: 0`), which is past any lifetime.
   */
  clear?: "all" | "scoped";
  /**
   * For a durable store that several processes share, opens a new handle
   * with its own connection onto the backing store this test's `makeStore`
   * set up, as a fresh worker would. The suite then checks that a record
   * written through one handle survives that handle closing, and, unless
   * `atomicTake` is `false`, that several other handles taking it at once
   * hand it to exactly one of them. Leave it out for an in-memory store; the
   * suite registers an ignored case naming what is not covered.
   */
  openHandle?(): Promise<AuthRequestStorage> | AuthRequestStorage;
  /**
   * Closes a store the suite is done with, releasing its connection: the one
   * `makeStore` returned, after each test, and each handle
   * {@linkcode AuthRequestStorageContractOptions.openHandle} opened, even
   * when the test fails. Defaults to doing nothing.
   */
  closeHandle?(store: AuthRequestStorage): Promise<void> | void;
  /**
   * Overrides the name passed to the outer `describe` block. Defaults to
   * `"AuthRequestStorage contract"`.
   */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

function record(
  clock: Clock,
  overrides: Partial<AuthRequestRecord> = {},
): AuthRequestRecord {
  return {
    codeVerifier: new Secret("verifier-1"),
    returnTo: "/dashboard",
    scope: "openid profile",
    maxAgeSeconds: 300,
    scopeForwarded: true,
    replacesSession: new Secret("session-1"),
    createdAtMs: clock.now(),
    ...overrides,
  };
}

/**
 * Runs the {@link AuthRequestStorage} contract suite. Call it from your own
 * test file — it registers `describe` / `it` blocks the test runner picks up.
 *
 * The concurrency cases take one `state` from eight callers at once. A store
 * whose `take` reads, awaits, then deletes hands the record to more than one
 * of them and fails in practice — a race is probabilistic, so a lucky
 * interleaving can still pass a single run.
 */
export function runAuthRequestStorageContractTests(
  options: AuthRequestStorageContractOptions,
): void {
  const clock = options.clock ?? systemClock;
  const atomicTake = options.atomicTake ?? true;
  const clearScope = options.clear ?? "all";

  const closeHandle = async (handle: AuthRequestStorage) => {
    await options.closeHandle?.(handle);
  };

  describe(options.describeName ?? "AuthRequestStorage contract", () => {
    let store: AuthRequestStorage;

    beforeEach(async () => {
      store = await options.makeStore();
    });

    afterEach(async () => {
      await closeHandle(store);
    });

    describe("set / get / delete / clear", () => {
      it("returns null for an unknown state [contract:auth-request-storage/set-get-delete/returns-null-unknown-state]", async () => {
        expect(await store.get("no-such-state")).toBe(null);
      });

      it("round-trips every field of a stored record [contract:auth-request-storage/set-get-delete/round-trips-every-field-stored]", async () => {
        const stored = record(clock);
        await store.set("state-1", stored);
        const found = await store.get("state-1");
        expectSecretFields(
          found,
          ["codeVerifier", "replacesSession"],
          "AuthRequestRecord",
        );
        expect(found).toStrictEqual(stored);
      });

      it("returns a recorded maxAge of null as null, not as an absent field [contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null]", async () => {
        const stored = record(clock, {
          maxAgeSeconds: null,
          scopeForwarded: false,
        });
        await store.set("state-1", stored);
        expect(
          await store.get("state-1"),
          "null records a sign-in that carried no max_age; an absent field " +
            "makes the callback fall back to its own pinned max_age",
        ).toStrictEqual(stored);
      });

      it("keeps records under different states independent [contract:auth-request-storage/set-get-delete/keeps-records-under-different-states]", async () => {
        await store.set(
          "state-1",
          record(clock, { codeVerifier: new Secret("verifier-1") }),
        );
        await store.set(
          "state-2",
          record(clock, { codeVerifier: new Secret("verifier-2") }),
        );
        expect(
          secretText(
            (await store.get("state-1"))?.codeVerifier,
            "codeVerifier",
          ),
        ).toBe("verifier-1");
        expect(
          secretText(
            (await store.get("state-2"))?.codeVerifier,
            "codeVerifier",
          ),
        ).toBe("verifier-2");
      });

      it("deletes one record and leaves the others [contract:auth-request-storage/set-get-delete/deletes-record-leaves-others]", async () => {
        await store.set("state-1", record(clock));
        await store.set("state-2", record(clock));
        await store.delete("state-1");
        expect(await store.get("state-1")).toBe(null);
        assert(
          (await store.get("state-2")) !== null,
          "delete must remove only the named state",
        );
      });

      if (clearScope === "all") {
        it("clears every record [contract:auth-request-storage/set-get-delete/clears-every-record]", async () => {
          await store.set("state-1", record(clock));
          await store.set("state-2", record(clock));
          await store.clear();
          expect(await store.get("state-1")).toBe(null);
          expect(await store.get("state-2")).toBe(null);
        });
      } else {
        it('leaves every in-progress record in place (clear: "scoped") [contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place]', async () => {
          const first = record(clock, {
            codeVerifier: new Secret("verifier-1"),
          });
          const second = record(clock, {
            codeVerifier: new Secret("verifier-2"),
          });
          await store.set("state-1", first);
          await store.set("state-2", second);
          await store.clear();
          const message =
            "clear() on a shared store must not cancel another user's sign-in " +
            "that is still in progress";
          expect(await store.get("state-2"), message).toStrictEqual(second);
          expect(await store.take("state-1"), message).toStrictEqual(first);
        });

        it('removes a record past any lifetime (clear: "scoped") [contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime]', async () => {
          await store.set("expired", record(clock, { createdAtMs: 0 }));
          await store.clear();
          expect(
            await store.get("expired"),
            "a scoped clear() must still remove expired records",
          ).toBe(null);
        });
      }
    });

    describe("take", () => {
      it("is implemented [contract:auth-request-storage/take/implemented]", () => {
        assert(
          typeof store.take === "function",
          "take is required: DirectClient claims each record with it. " +
            "Implement it atomically, or pass `atomicTake: false` to " +
            "record that it cannot be.",
        );
      });

      it("returns the record and removes it [contract:auth-request-storage/take/returns-record-removes]", async () => {
        const stored = record(clock);
        await store.set("state-1", stored);
        expect(await store.take("state-1")).toStrictEqual(stored);
        expect(
          await store.get("state-1"),
          "a taken record must not be readable again",
        ).toBe(null);
        expect(await store.take("state-1")).toBe(null);
      });

      it("returns null for an unknown state [contract:auth-request-storage/take/returns-null-unknown-state]", async () => {
        expect(await store.take("no-such-state")).toBe(null);
      });

      if (atomicTake) {
        it(`hands one record to exactly one of ${CONCURRENT_CALLERS} concurrent takes [contract:auth-request-storage/take/hands-record-exactly-n-concurrent]`, async () => {
          const stored = record(clock);
          await store.set("state-1", stored);
          const results = await race(() => store.take("state-1"));
          const winners = results.filter((result) => result !== null);
          expect(
            winners.length,
            "a state is single-use — callbacks racing on it must not each " +
              "receive the PKCE verifier",
          ).toBe(1);
          expect(winners[0]).toStrictEqual(stored);
          expect(await store.get("state-1")).toBe(null);
        });

        it("hands each record to its own taker when two states are taken concurrently [contract:auth-request-storage/take/hands-each-record-own-taker]", async () => {
          await store.set(
            "state-1",
            record(clock, { codeVerifier: new Secret("verifier-1") }),
          );
          await store.set(
            "state-2",
            record(clock, { codeVerifier: new Secret("verifier-2") }),
          );
          const [first, second] = await Promise.all([
            store.take("state-1"),
            store.take("state-2"),
          ]);
          expect(secretText(first?.codeVerifier, "codeVerifier")).toBe(
            "verifier-1",
          );
          expect(secretText(second?.codeVerifier, "codeVerifier")).toBe(
            "verifier-2",
          );
        });
      } else {
        it.skip("take is not atomic — two callbacks racing on one state can both redeem it (atomicTake: false) [contract:auth-request-storage/take-not-implemented-two-callbacks]", () => {});
      }
    });

    const openHandle = options.openHandle;
    describe("independent handles", () => {
      if (!openHandle) {
        it.skip("not run across independent handles — a record's survival and single redemption across workers is not covered (no openHandle) [contract:auth-request-storage/independent-handles-not-covered]", () => {});
        return;
      }
      const open = openHandle;

      async function withHandles<T>(
        count: number,
        use: (handles: AuthRequestStorage[]) => Promise<T>,
      ): Promise<T> {
        const handles: AuthRequestStorage[] = [];
        try {
          while (handles.length < count) handles.push(await open());
          return await use(handles);
        } finally {
          await Promise.all(handles.map((handle) => closeHandle(handle)));
        }
      }

      async function writeThroughClosedHandle(
        stored: AuthRequestRecord,
      ): Promise<void> {
        await withHandle((writer) => writer.set("state-1", stored));
      }

      async function withHandle<T>(
        use: (handle: AuthRequestStorage) => Promise<T> | T,
      ): Promise<T> {
        const handle = await open();
        try {
          return await use(handle);
        } finally {
          await closeHandle(handle);
        }
      }

      it("keeps a record written through one handle after that handle closes [contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes]", async () => {
        const stored = record(clock);
        await writeThroughClosedHandle(stored);
        await withHandle(async (reader) => {
          expect(
            await reader.get("state-1"),
            "a record must outlive the worker connection that wrote it",
          ).toStrictEqual(stored);
        });
      });

      if (atomicTake) {
        it(`hands a record to exactly one of ${CONCURRENT_CALLERS} independent handles taking it at once [contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles]`, async () => {
          const stored = record(clock);
          await writeThroughClosedHandle(stored);
          const results = await withHandles(CONCURRENT_CALLERS, (handles) =>
            Promise.all(handles.map((handle) => handle.take("state-1"))),
          );
          expect(
            results.filter((result) => result !== null),
            "workers with their own connections taking one state at once " +
              "must not each receive the PKCE verifier",
          ).toStrictEqual([stored]);
          await withHandle(async (fresh) => {
            expect(
              await fresh.get("state-1"),
              "a taken record must be gone for every handle",
            ).toBe(null);
          });
        });
      }
    });
  });
}
