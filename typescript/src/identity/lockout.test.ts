import { describe, expect, it } from "vitest";
import { ManualClock } from "../testing/clock.ts";
import {
  DefaultAccountLockout,
  type AccountLockoutOptions,
  type LockoutStore,
  MemoryLockoutStore,
} from "./lockout.ts";

const clock = new ManualClock(0);

function at<T>(now: number, call: () => Promise<T>): Promise<T> {
  clock.set(now);
  return call();
}

interface HeldLockWrite {
  store: LockoutStore;
  reached: Promise<void>;
  release(): void;
}

function holdLockWrites(inner: MemoryLockoutStore): HeldLockWrite {
  const reached = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const held = async <T>(write: () => Promise<T>): Promise<T> => {
    reached.resolve();
    await release.promise;
    return write();
  };
  return {
    store: {
      get: (userId, now) => inner.get(userId, now),
      increment: (userId, now) => inner.increment(userId, now),
      clear: (userId) => inner.clear(userId),
      set: (userId, record) => held(() => inner.set(userId, record)),
      lock: (userId, record, now) =>
        held(() => inner.lock(userId, record, now)),
      release: (userId, maxAttempts, now) =>
        inner.release(userId, maxAttempts, now),
    },
    reached: reached.promise,
    release: () => release.resolve(),
  };
}

describe("DefaultAccountLockout", () => {
  it("locks after the consecutive-failure threshold", async () => {
    const lockout = new DefaultAccountLockout({
      clock,
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });
    const now = 1_000_000;

    expect(
      (await at(now, () => lockout.recordFailure("u1"))).locked,
    ).toStrictEqual(false);
    expect(
      (await at(now, () => lockout.recordFailure("u1"))).locked,
    ).toStrictEqual(false);
    const third = await at(now, () => lockout.recordFailure("u1"));
    expect(third.locked).toStrictEqual(true);
    expect(third.justLocked).toStrictEqual(true);
    expect(third.failures).toStrictEqual(3);
    expect(third.lockedUntil).toStrictEqual(now + 60_000);

    const status = await at(now + 1, () => lockout.status("u1"));
    expect(status.locked).toStrictEqual(true);
    expect(status.lockedUntil).toStrictEqual(now + 60_000);
  });

  it("keeps the lock end the lockout event reported when a later over-budget attempt locks too", async () => {
    const lockout = new DefaultAccountLockout({
      clock,
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });

    const results = await Promise.all(
      [1000, 1000, 1000, 1001].map((now) =>
        at(now, () => lockout.reserveAttempt("u1")),
      ),
    );

    expect(results[2]).toStrictEqual({
      failures: 3,
      locked: true,
      justLocked: true,
      lockedUntil: 61_000,
    });
    expect(results[3]).toStrictEqual({
      failures: 4,
      locked: true,
      justLocked: false,
      lockedUntil: 61_000,
    });
    expect(results.filter((r) => r.justLocked).length).toStrictEqual(1);
    expect(await at(1001, () => lockout.status("u1"))).toStrictEqual({
      locked: true,
      failures: 4,
      lockedUntil: 61_000,
    });
  });

  it("reports no new lock when a reset lands before the threshold attempt's lock", async () => {
    const inner = new MemoryLockoutStore();
    const { store, reached, release } = holdLockWrites(inner);
    const lockout = new DefaultAccountLockout({
      clock,
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store,
    });
    const now = 1_000_000;
    for (let i = 0; i < 2; i++) await inner.increment("u1", now);

    const threshold = at(now, () => lockout.reserveAttempt("u1"));
    await reached;
    await lockout.reset("u1");
    release();

    expect(
      (await threshold).justLocked,
      "the lockout event fires only for a lock that exists",
    ).toStrictEqual(false);
    expect(
      (await at(now + 1, () => lockout.status("u1"))).locked,
    ).toStrictEqual(false);
  });

  it("two instances sharing a store agree on failures and the lock", async () => {
    const store = new MemoryLockoutStore();
    const first = new DefaultAccountLockout({
      clock,
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store,
    });
    const second = new DefaultAccountLockout({
      clock,
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store,
    });
    const now = 1_000_000;

    await at(now, () => first.recordFailure("u1"));
    await at(now, () => second.recordFailure("u1"));
    const third = await at(now, () => first.recordFailure("u1"));

    expect(third.justLocked).toBe(true);
    expect(await at(now + 1, () => second.status("u1"))).toStrictEqual({
      locked: true,
      failures: 3,
      lockedUntil: now + 60_000,
    });

    await second.reset("u1");
    expect(await at(now + 1, () => first.status("u1"))).toStrictEqual({
      locked: false,
      failures: 0,
    });
  });

  it("requires a store, naming the option and the choices", () => {
    expect(
      () =>
        // @ts-expect-error store is required
        new DefaultAccountLockout({
          clock,
          maxAttempts: 3,
        }),
    ).toThrow(
      new TypeError(
        "DefaultAccountLockout requires options.store. Pass a LockoutStore over " +
          "storage every instance shares, such as columns on your users " +
          "table, or MemoryLockoutStore for a single process, tests and " +
          "local development.",
      ),
    );
  });

  it("requires options at all", () => {
    expect(
      () =>
        // @ts-expect-error options are required
        new DefaultAccountLockout(),
    ).toThrow(/DefaultAccountLockout requires options\.store/);
    expect(
      () =>
        new DefaultAccountLockout(
          undefined as unknown as AccountLockoutOptions,
        ),
    ).toThrow(TypeError);
  });
});

describe("DefaultAccountLockout.releaseAttempt", () => {
  const now = 1_000_000;

  function lockoutOver(store: LockoutStore): DefaultAccountLockout {
    return new DefaultAccountLockout({
      clock,
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store,
    });
  }

  it("takes back one reserved attempt", async () => {
    const lockout = lockoutOver(new MemoryLockoutStore());
    await at(now, () => lockout.reserveAttempt("u1"));
    await at(now, () => lockout.reserveAttempt("u1"));

    expect(await at(now, () => lockout.releaseAttempt("u1"))).toStrictEqual(
      true,
    );

    expect(await at(now, () => lockout.status("u1"))).toStrictEqual({
      locked: false,
      failures: 1,
      lockedUntil: undefined,
    });
  });
});

describe("MemoryLockoutStore", () => {
  const now = 1_000_000;
  const hour = 60 * 60_000;

  it("sweeps expired records as failures accumulate", async () => {
    const store = new MemoryLockoutStore({ ttlMs: hour });
    for (let i = 0; i < 50; i++) await store.increment(`idle:${i}`, now);
    expect(store.size).toBe(50);

    for (let i = 0; i < 1_000; i++) {
      await store.increment("active", now + 2 * hour);
    }
    expect(store.size).toBe(1);
  });

  it("reclaims expired records at capacity before evicting live ones", async () => {
    const store = new MemoryLockoutStore({ ttlMs: hour, maxEntries: 3 });
    for (let i = 0; i < 3; i++) await store.increment("expired", now);
    await store.increment("live-a", now + hour - 1);
    await store.increment("live-b", now + hour - 1);

    await store.increment("new", now + hour);

    expect(await store.get("expired", now + hour)).toStrictEqual(undefined);
    expect(await store.get("live-a", now + hour)).toStrictEqual({
      failures: 1,
    });
    expect(await store.get("live-b", now + hour)).toStrictEqual({
      failures: 1,
    });
  });

  it("evicts the record with the fewest failures before one closer to locking", async () => {
    const store = new MemoryLockoutStore({ maxEntries: 2 });
    await store.increment("warm", now);
    await store.increment("warm", now);
    await store.increment("cold", now + 1);

    await store.increment("new", now + 2);

    expect(await store.get("warm", now + 2)).toStrictEqual({ failures: 2 });
    expect(await store.get("cold", now + 2)).toStrictEqual(undefined);
  });

  it("evicts an unlocked record before a locked one", async () => {
    const store = new MemoryLockoutStore({ maxEntries: 2 });
    const lockout = new DefaultAccountLockout({
      clock,
      maxAttempts: 2,
      lockDurationMs: hour,
      store,
    });
    await at(now, () => lockout.recordFailure("locked"));
    await at(now, () => lockout.recordFailure("locked"));
    for (let i = 0; i < 5; i++) await store.increment("busy", now);

    await store.increment("new", now + 1);

    expect((await at(now + 1, () => lockout.status("locked"))).locked).toBe(
      true,
    );
    expect(await store.get("busy", now + 1)).toStrictEqual(undefined);
  });

  it("evicts the longest-idle record among those with equal failures", async () => {
    const store = new MemoryLockoutStore({ maxEntries: 2 });
    await store.increment("idle", now);
    await store.increment("recent", now + 10);

    await store.increment("new", now + 20);

    expect(await store.get("idle", now + 20)).toStrictEqual(undefined);
    expect(await store.get("recent", now + 20)).toStrictEqual({ failures: 1 });
  });

  it("rejects a cap or TTL that is not a positive number", () => {
    expect(() => new MemoryLockoutStore({ maxEntries: 0 })).toThrow(RangeError);
    expect(() => new MemoryLockoutStore({ maxEntries: 1.5 })).toThrow(
      RangeError,
    );
    expect(() => new MemoryLockoutStore({ ttlMs: 0 })).toThrow(RangeError);
    expect(() => new MemoryLockoutStore({ ttlMs: Number.NaN })).toThrow(
      RangeError,
    );
    expect(
      () => new MemoryLockoutStore({ maxEntries: Infinity, ttlMs: Infinity }),
    ).not.toThrow();
  });
});
