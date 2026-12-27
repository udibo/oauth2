import { Secret } from "../models/secret.ts";
import { describe, expect, it } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import {
  MemoryAuthRequestStorage,
  storedAuthRequestRecord,
  restoreAuthRequestRecord,
  storedTokenBundle,
  restoreTokenBundle,
} from "./storage.ts";

const TEN_MINUTES = 10 * 60 * 1000;

describe("MemoryAuthRequestStorage", () => {
  it("prunes records past the TTL when a new one is written", () => {
    using time = new FakeTime();
    const storage = new MemoryAuthRequestStorage();
    storage.set("abandoned", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });

    time.tick(TEN_MINUTES + 1);
    storage.set("fresh", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("abandoned")).toBe(null);
    expect(storage.get("fresh")?.codeVerifier?.expose()).toStrictEqual("v2");
  });

  it("keeps records still inside the TTL when a new one is written", () => {
    using time = new FakeTime();
    const storage = new MemoryAuthRequestStorage();
    storage.set("pending", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });

    time.tick(TEN_MINUTES);
    storage.set("fresh", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("pending")?.codeVerifier?.expose()).toStrictEqual("v1");
  });

  it("honours a configured TTL", () => {
    using time = new FakeTime();
    const storage = new MemoryAuthRequestStorage({ ttlMs: 1000 });
    storage.set("abandoned", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });

    time.tick(1001);
    storage.set("fresh", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("abandoned")).toBe(null);
  });

  it("never prunes with an infinite TTL", () => {
    using time = new FakeTime();
    const storage = new MemoryAuthRequestStorage({ ttlMs: Infinity });
    storage.set("pending", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });

    time.tick(365 * 24 * 60 * 60 * 1000);
    storage.set("fresh", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("pending")?.codeVerifier?.expose()).toStrictEqual("v1");
  });

  it("visits only the expired prefix and the first fresh record when pruning", () => {
    using time = new FakeTime();
    const storage = new MemoryAuthRequestStorage();
    let visits = 0;
    const countedRecord = (codeVerifier: string) => {
      const createdAt = Date.now();
      return {
        codeVerifier: new Secret(codeVerifier),
        get createdAtMs() {
          visits++;
          return createdAt;
        },
      };
    };
    storage.set("expired-1", countedRecord("v1"));
    storage.set("expired-2", countedRecord("v2"));
    time.tick(TEN_MINUTES + 1);
    for (let i = 0; i < 100; i++) storage.set(`fresh-${i}`, countedRecord("v"));

    visits = 0;
    storage.set("next", {
      codeVerifier: new Secret("v"),
      createdAtMs: Date.now(),
    });

    expect(visits).toStrictEqual(1);
    expect(storage.get("expired-1")).toBe(null);
    expect(storage.get("expired-2")).toBe(null);
  });

  it("prunes a record rewritten under an existing state by its newest write", () => {
    using time = new FakeTime();
    const storage = new MemoryAuthRequestStorage();
    storage.set("rewritten", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });
    storage.set("abandoned", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });

    time.tick(60_000);
    storage.set("rewritten", {
      codeVerifier: new Secret("v3"),
      createdAtMs: Date.now(),
    });
    time.tick(TEN_MINUTES - 60_000 + 1);
    storage.set("fresh", {
      codeVerifier: new Secret("v4"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("abandoned")).toBe(null);
    expect(storage.get("rewritten")?.codeVerifier?.expose()).toStrictEqual(
      "v3",
    );
  });

  it("keeps at most maxEntries records under a burst, evicting the oldest write first", () => {
    const storage = new MemoryAuthRequestStorage({ maxEntries: 3 });
    for (let i = 0; i < 20; i++) {
      storage.set(`state-${i}`, {
        codeVerifier: new Secret(`v${i}`),
        createdAtMs: Date.now(),
      });
    }

    const kept = Array.from({ length: 20 }, (_, i) => `state-${i}`).filter(
      (state) => storage.get(state) !== null,
    );
    expect(kept).toStrictEqual(["state-17", "state-18", "state-19"]);
  });

  it("caps the store at 1000 records by default", () => {
    const storage = new MemoryAuthRequestStorage();
    for (let i = 0; i <= 1000; i++) {
      storage.set(`state-${i}`, {
        codeVerifier: new Secret("v"),
        createdAtMs: Date.now(),
      });
    }

    expect(storage.get("state-0")).toBe(null);
    expect(storage.get("state-1")?.codeVerifier?.expose()).toStrictEqual("v");
    expect(storage.get("state-1000")?.codeVerifier?.expose()).toStrictEqual(
      "v",
    );
  });

  it("evicts nothing when a write replaces a record already at the cap", () => {
    const storage = new MemoryAuthRequestStorage({ maxEntries: 2 });
    storage.set("a", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });
    storage.set("b", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });
    storage.set("a", {
      codeVerifier: new Secret("v3"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("a")?.codeVerifier?.expose()).toStrictEqual("v3");
    expect(storage.get("b")?.codeVerifier?.expose()).toStrictEqual("v2");
  });

  it("counts a rewritten record as the newest when choosing what to evict", () => {
    const storage = new MemoryAuthRequestStorage({ maxEntries: 2 });
    storage.set("a", {
      codeVerifier: new Secret("v1"),
      createdAtMs: Date.now(),
    });
    storage.set("b", {
      codeVerifier: new Secret("v2"),
      createdAtMs: Date.now(),
    });
    storage.set("a", {
      codeVerifier: new Secret("v3"),
      createdAtMs: Date.now(),
    });
    storage.set("c", {
      codeVerifier: new Secret("v4"),
      createdAtMs: Date.now(),
    });

    expect(storage.get("b")).toBe(null);
    expect(storage.get("a")?.codeVerifier?.expose()).toStrictEqual("v3");
    expect(storage.get("c")?.codeVerifier?.expose()).toStrictEqual("v4");
  });

  it("never evicts by count with an infinite maxEntries", () => {
    const storage = new MemoryAuthRequestStorage({ maxEntries: Infinity });
    for (let i = 0; i <= 1000; i++) {
      storage.set(`state-${i}`, {
        codeVerifier: new Secret("v"),
        createdAtMs: Date.now(),
      });
    }

    expect(storage.get("state-0")?.codeVerifier?.expose()).toStrictEqual("v");
  });

  it("refuses a maxEntries that is not a positive integer", () => {
    for (const maxEntries of [0, -1, 1.5, Number.NaN]) {
      expect(
        () => new MemoryAuthRequestStorage({ maxEntries }),
        `maxEntries ${maxEntries}`,
      ).toThrow(RangeError);
    }
  });
});

it("keeps pre-upgrade storage keys and distinguishes zero, null and omitted ages", () => {
  const base = { codeVerifier: "verifier", createdAt: 0 };
  for (const stored of [
    base,
    { ...base, maxAge: 0 },
    { ...base, maxAge: null },
  ]) {
    const record = restoreAuthRequestRecord(stored);
    expect(record.createdAtMs).toBe(0);
    expect(storedAuthRequestRecord(record)).toStrictEqual(stored);
  }
  const bundle = {
    accessToken: "token",
    tokenType: "Bearer" as const,
    accessTokenExpiresAt: 0,
  };
  expect(restoreTokenBundle(bundle).accessTokenExpiresAtMs).toBe(0);
  expect(storedTokenBundle(restoreTokenBundle(bundle))).toStrictEqual(bundle);
});
