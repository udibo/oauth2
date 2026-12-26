import { describe, expect, it } from "vitest";
import { rejection } from "../_test_assert.ts";
import { ManualClock } from "../testing/clock.ts";
import { IdentityError } from "./errors.ts";
import type { IdentityEvent } from "./events.ts";
import {
  enforceRateLimit,
  MemoryRateLimitStore,
  DefaultRateLimiter,
  type RateLimiter,
} from "./rate-limit.ts";

const clock = new ManualClock(0);

function at<T>(now: number, call: () => Promise<T>): Promise<T> {
  clock.set(now);
  return call();
}

describe("DefaultRateLimiter store", () => {
  it("refuses a store with a missing or invalid resetAtMs", async () => {
    const store = new MemoryRateLimitStore();
    for (const result of [
      { count: 1, resetAt: 42 },
      { count: 1, resetAtMs: NaN },
    ]) {
      Object.assign(store, { increment: () => Promise.resolve(result) });
      await expect(
        new DefaultRateLimiter({ store }).check("signin:a"),
      ).rejects.toThrow("resetAtMs");
    }
  });

  it("two instances sharing a store agree on the limit", async () => {
    const store = new MemoryRateLimitStore();
    const first = new DefaultRateLimiter({
      limit: 3,
      windowMs: 1000,
      store,
      clock,
    });
    const second = new DefaultRateLimiter({
      limit: 3,
      windowMs: 1000,
      store,
      clock,
    });
    const t0 = 1_000_000;

    expect((await at(t0, () => first.check("signin:a"))).remaining).toBe(2);
    expect((await at(t0, () => second.check("signin:a"))).remaining).toBe(1);
    expect((await at(t0, () => first.check("signin:a"))).allowed).toBe(true);
    expect(await at(t0 + 400, () => second.check("signin:a"))).toStrictEqual({
      allowed: false,
      remaining: 0,
      resetAtMs: t0 + 1000,
      retryAfterMs: 600,
    });

    await first.reset("signin:a");
    expect((await at(t0 + 400, () => second.check("signin:a"))).allowed).toBe(
      true,
    );
  });

  it("requires a store, naming the option and the choices", () => {
    expect(
      () =>
        // @ts-expect-error store is required
        new DefaultRateLimiter({ limit: 5 }),
    ).toThrow(
      new TypeError(
        "DefaultRateLimiter requires options.store. Pass a RateLimitStore over " +
          "Redis or a database every instance shares, or " +
          "MemoryRateLimitStore for a single process, tests and local " +
          "development.",
      ),
    );
  });

  it("requires options at all", () => {
    expect(
      () =>
        // @ts-expect-error options are required
        new DefaultRateLimiter(),
    ).toThrow(/DefaultRateLimiter requires options\.store/);
  });
});

describe("MemoryRateLimitStore", () => {
  const t0 = 1_000_000;

  it("sweeps lapsed buckets as writes accumulate", async () => {
    const store = new MemoryRateLimitStore();
    for (let i = 0; i < 50; i++) {
      await store.increment(`lapsing:${i}`, 1_000, t0);
    }
    expect(store.size).toStrictEqual(50);

    const later = t0 + 2_000;
    for (let i = 0; i < 1_000; i++) {
      await store.increment("still-live", 60_000, later);
    }
    expect(store.size).toStrictEqual(1);
  });

  it("reclaims lapsed buckets at capacity before touching live ones", async () => {
    const store = new MemoryRateLimitStore();
    for (let i = 0; i < 10_000; i++) {
      await store.increment(`lapsing:${i}`, 1_000, t0);
    }
    expect(store.size).toStrictEqual(10_000);

    const later = t0 + 5_000;
    for (let i = 0; i < 5_000; i++) {
      await store.increment(`live:${i}`, 60_000, later);
    }
    expect(store.size).toStrictEqual(5_000);
    expect(
      (await store.increment("live:0", 60_000, later)).count,
    ).toStrictEqual(2);
  });

  it("evicts the coldest bucket first when every bucket is live", async () => {
    const store = new MemoryRateLimitStore();
    await store.increment("warm", 60 * 60_000, t0);
    await store.increment("warm", 60 * 60_000, t0);
    for (let i = 0; i < 10_000; i++) {
      await store.increment(`cold:${i}`, 60 * 60_000, t0);
    }

    expect(
      (await store.increment("warm", 60 * 60_000, t0)).count,
    ).toStrictEqual(3);
  });

  it("does not lose counts under concurrent increments", async () => {
    const store = new MemoryRateLimitStore();
    const hits = await Promise.all(
      Array.from({ length: 100 }, () => store.increment("k", 60_000, t0)),
    );
    expect(hits.map((hit) => hit.count).sort((a, b) => a - b)).toStrictEqual(
      Array.from({ length: 100 }, (_, i) => i + 1),
    );
  });
});

describe("enforceRateLimit", () => {
  function countingLimiter(
    allowAfter: number,
  ): RateLimiter & { checks: string[] } {
    let hits = 0;
    const checks: string[] = [];
    return {
      checks,
      check(key) {
        checks.push(key);
        const allowed = ++hits <= allowAfter;
        return Promise.resolve({
          allowed,
          remaining: allowed ? allowAfter - hits : 0,
          resetAtMs: 0,
          retryAfterMs: allowed ? 0 : 4_242,
        });
      },
      reset: () => Promise.resolve(),
    };
  }

  function options(rateLimiter: RateLimiter | undefined, enforce: boolean) {
    const events: IdentityEvent[] = [];
    return {
      events,
      config: {
        rateLimiter,
        key: "signin:a@b.co",
        message: "Too many attempts.",
        enforce,
        event: {
          type: "sign_in.rate_limited",
          identifier: "a@b.co",
        } as const,
        emit: (event: IdentityEvent) => {
          events.push(event);
          return Promise.resolve();
        },
      },
    };
  }

  it("accepts a plain-object limiter and consults it", async () => {
    const limiter = countingLimiter(1);
    const { config } = options(limiter, true);

    await enforceRateLimit(config);
    expect(limiter.checks).toStrictEqual(["signin:a@b.co"]);
  });

  it("still throttles a flow whose service has no event seam", async () => {
    const limiter = countingLimiter(0);
    const error = await rejection(
      () =>
        enforceRateLimit({
          rateLimiter: limiter,
          key: "otp:signin:a@b.co",
          message: "Too many attempts.",
          enforce: true,
        }),
      IdentityError,
    );
    expect(error.code).toStrictEqual("rate_limited");
    expect(error.retryAfterMs).toStrictEqual(4_242);
    expect(limiter.checks).toStrictEqual(["otp:signin:a@b.co"]);
  });

  it("is a no-op without a limiter", async () => {
    const { config, events } = options(undefined, true);

    await enforceRateLimit(config);
    expect(events.length).toStrictEqual(0);
  });
});

describe("DefaultRateLimiter options", () => {
  it.each([
    [{ limit: 0 }, "DefaultRateLimiter limit must be a positive integer"],
    [{ limit: 1.5 }, "DefaultRateLimiter limit must be a positive integer"],
    [
      { windowMs: 0 },
      "DefaultRateLimiter windowMs must be a positive number of milliseconds",
    ],
    [
      { windowMs: Number.NaN },
      "DefaultRateLimiter windowMs must be a positive number of milliseconds",
    ],
    [
      { windowMs: -Infinity },
      "DefaultRateLimiter windowMs must be a positive number of milliseconds",
    ],
  ])("refuses %o", (options, message) => {
    expect(
      () =>
        new DefaultRateLimiter({
          store: new MemoryRateLimitStore(),
          ...options,
        }),
    ).toThrow(new TypeError(message));
  });

  it("accepts a window that never ends", () => {
    expect(
      () =>
        new DefaultRateLimiter({
          store: new MemoryRateLimitStore(),
          windowMs: Infinity,
        }),
    ).not.toThrow();
  });
});
