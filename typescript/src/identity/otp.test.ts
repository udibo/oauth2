import { assert, describe, expect, it } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import { rejection } from "../_test_assert.ts";
import {
  MemoryRateLimitStore,
  DefaultRateLimiter,
  type RateLimiter,
} from "./rate-limit.ts";
import { IdentityError } from "./errors.ts";
import {
  EmailOtpService,
  MemoryOtpStore,
  otpRateKey,
  type OtpRecord,
  type OtpStore,
} from "./otp.ts";

function makeService(options?: {
  digits?: number;
  ttlMs?: number;
  maxAttempts?: number;
  rateLimiter?: RateLimiter;
  protectionMode?: "enforce" | "log-only";
}) {
  const store = new MemoryOtpStore();
  const delivered: Array<{ code: string; expiresAt: number }> = [];
  const service = new EmailOtpService({ store, ...options });
  const request = (email: string, purpose = "signin") =>
    service.request({
      email,
      purpose,
      onDeliver: (code, expiresAt) => {
        delivered.push({ code: code.expose(), expiresAt });
      },
    });
  return { service, store, delivered, request };
}

describe("EmailOtpService", () => {
  it("request delivers a numeric code of the configured length", async () => {
    const { delivered, request } = makeService({ digits: 8 });
    await request("a@b.co");
    expect(delivered.length).toStrictEqual(1);
    expect(delivered[0].code).toMatch(/^\d{8}$/);
  });

  it("defaults to 6 digits and a 10 minute lifetime", async () => {
    using time = new FakeTime();
    const { delivered, request } = makeService();
    const { expiresAt } = await request("a@b.co");
    expect(delivered[0].code).toMatch(/^\d{6}$/);
    expect(expiresAt).toStrictEqual(time.now + 10 * 60 * 1000);
    expect(delivered[0].expiresAt).toStrictEqual(expiresAt);
  });

  it("stores only a hash of the code", async () => {
    const { store, delivered, request } = makeService();
    await request("a@b.co");
    const record = await store.findActive("a@b.co", "signin");
    assert.exists(record);
    expect(record.attempts).toStrictEqual(0);
    expect(record.codeHash.includes(delivered[0].code)).toStrictEqual(false);
  });

  it("verifies the right code once (single-use)", async () => {
    const { service, delivered, request } = makeService();
    await request("a@b.co");
    const code = delivered[0].code;
    expect(
      await service.verify({ email: "a@b.co", purpose: "signin", code }),
    ).toStrictEqual({ status: "success" });
    expect(
      await service.verify({ email: "a@b.co", purpose: "signin", code }),
    ).toStrictEqual({ status: "invalid" });
  });

  it("binds an account code to its issuance-time subject", async () => {
    const { service } = makeService();
    let code = "";
    await service.request({
      email: "a@b.co",
      purpose: "signin",
      subject: "account-a",
      onDeliver: (delivered) => {
        code = delivered.expose();
      },
    });

    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        subject: "account-b",
        code,
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        subject: "account-a",
        code,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("tolerates whitespace in the submitted code", async () => {
    const { service, delivered, request } = makeService();
    await request("a@b.co");
    const code = delivered[0].code;
    const spaced = ` ${code.slice(0, 3)} ${code.slice(3)} `;
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: spaced,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("rejects a wrong code, the right code for another email, and an unknown email", async () => {
    const { service, delivered, request } = makeService();
    await request("a@b.co");
    const code = delivered[0].code;
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: "000000",
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({ email: "x@b.co", purpose: "signin", code }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({
        email: "ghost@b.co",
        purpose: "signin",
        code: "123456",
      }),
    ).toStrictEqual({ status: "invalid" });
  });

  it("records one store attempt for missing and live records without spending a real budget", async () => {
    const backing = new MemoryOtpStore();
    const attempted: string[] = [];
    const store: OtpStore = {
      create: (record) => backing.create(record),
      findActive: (email, purpose) => backing.findActive(email, purpose),
      recordAttempt: async (id) => {
        attempted.push(id);
        return await backing.recordAttempt(id);
      },
      consume: (id) => backing.consume(id),
      invalidateById: (id) => backing.invalidateById(id),
      invalidate: (email, purpose) => backing.invalidate(email, purpose),
    };
    const service = new EmailOtpService({ store });
    let code = "";
    const requested = await service.request({
      email: "a@b.co",
      purpose: "signin",
      onDeliver: (delivered) => {
        code = delivered.expose();
      },
    });

    expect(
      await service.verify({
        email: "ghost@b.co",
        purpose: "signin",
        code: "123456",
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(attempted).toHaveLength(1);
    expect(attempted[0]).not.toStrictEqual(requested.id);
    expect((await backing.findActive("a@b.co", "signin"))?.attempts).toBe(0);

    const wrong = code === "000000" ? "111111" : "000000";
    expect(
      await service.verify({ email: "a@b.co", purpose: "signin", code: wrong }),
    ).toStrictEqual({ status: "invalid" });
    expect(attempted).toHaveLength(2);
    expect(attempted[1]).toStrictEqual(requested.id);
    expect((await backing.findActive("a@b.co", "signin"))?.attempts).toBe(1);
    expect(
      await service.verify({ email: "a@b.co", purpose: "signin", code }),
    ).toStrictEqual({ status: "success" });
  });

  it("scopes codes by purpose", async () => {
    const { service, delivered, request } = makeService();
    await request("a@b.co", "signin");
    const code = delivered[0].code;
    expect(
      await service.verify({ email: "a@b.co", purpose: "step-up", code }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({ email: "a@b.co", purpose: "signin", code }),
    ).toStrictEqual({ status: "success" });
  });

  it("locks the code when the attempt budget is spent, then reports invalid", async () => {
    const { service, delivered, request } = makeService({ maxAttempts: 3 });
    await request("a@b.co");
    const code = delivered[0].code;
    const wrong = { email: "a@b.co", purpose: "signin", code: "000000" };
    expect(await service.verify(wrong)).toStrictEqual({ status: "invalid" });
    expect(await service.verify(wrong)).toStrictEqual({ status: "invalid" });
    expect(await service.verify(wrong)).toStrictEqual({ status: "locked" });
    expect(
      await service.verify({ email: "a@b.co", purpose: "signin", code }),
    ).toStrictEqual({ status: "invalid" });
  });

  it("accepts the right code on the last budgeted attempt", async () => {
    const { service, delivered, request } = makeService({ maxAttempts: 3 });
    await request("a@b.co");
    const wrong = { email: "a@b.co", purpose: "signin", code: "000000" };
    expect(await service.verify(wrong)).toStrictEqual({ status: "invalid" });
    expect(await service.verify(wrong)).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[0].code,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("bounds concurrent wrong guesses to the attempt budget (no stale-count bypass)", async () => {
    const store = new MemoryOtpStore();
    let compared = 0;
    const countingStore: OtpStore = {
      create: (record) => store.create(record),
      findActive: async (email, purpose) => {
        const record = await store.findActive(email, purpose);
        if (!record) return null;
        return {
          ...record,
          get codeHash(): string {
            compared++;
            return record.codeHash;
          },
        };
      },
      recordAttempt: (id) => store.recordAttempt(id),
      consume: (id) => store.consume(id),
      invalidateById: (id) => store.invalidateById(id),
      invalidate: (email, purpose) => store.invalidate(email, purpose),
    };
    const delivered: Array<{ code: string; expiresAt: number }> = [];
    const service = new EmailOtpService({
      store: countingStore,
      maxAttempts: 3,
    });
    await service.request({
      email: "a@b.co",
      purpose: "signin",
      onDeliver: (code, expiresAt) => {
        delivered.push({ code: code.expose(), expiresAt });
      },
    });

    const wrong = (n: number) =>
      service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: `90000${n}`.slice(-6),
      });
    await Promise.all([1, 2, 3, 4, 5, 6, 7, 8].map(wrong));
    expect(
      compared,
      `exactly maxAttempts guesses reach the compare, got ${compared}`,
    ).toStrictEqual(3);
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[0].code,
      }),
      "the budget must be spent — the real code no longer works",
    ).toStrictEqual({ status: "invalid" });
  });

  it("reports expired for a code past its lifetime", async () => {
    using time = new FakeTime();
    const { service, delivered, request } = makeService({ ttlMs: 60_000 });
    await request("a@b.co");
    time.tick(60_001);
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[0].code,
      }),
    ).toStrictEqual({ status: "expired" });
  });

  it("re-requesting invalidates the prior code", async () => {
    const { service, delivered, request } = makeService();
    await request("a@b.co");
    await request("a@b.co");
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[0].code,
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[1].code,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("invalidate drops the active code for (email, purpose) only", async () => {
    const { service, delivered, request } = makeService();
    await request("a@b.co");
    await request("a@b.co", "step-up");

    await service.invalidate("a@b.co", "signin");

    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[0].code,
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "step-up",
        code: delivered[1].code,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("invalidate resolves when nothing is active", async () => {
    const { service } = makeService();
    expect(await service.invalidate("ghost@b.co", "signin")).toStrictEqual(
      undefined,
    );
  });

  it("invalidateCode drops one code by id and spares a newer one", async () => {
    const { service, delivered, request } = makeService();
    const first = await request("a@b.co");
    const second = await request("a@b.co");

    await service.invalidateCode(first.id);

    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: delivered[1].code,
      }),
      "the newer code is untouched by an older code's invalidation",
    ).toStrictEqual({ status: "success" });
    expect(second.id === first.id).toStrictEqual(false);
  });

  it("a successful verify retires an older code that overlapping requests left live", async () => {
    const store = new MemoryOtpStore();
    const overlapping = new EmailOtpService({
      store: {
        create: (record) => store.create(record),
        findActive: (email, purpose) => store.findActive(email, purpose),
        recordAttempt: (id) => store.recordAttempt(id),
        consume: (id) => store.consume(id),
        invalidateById: (id) => store.invalidateById(id),
        invalidate: () => Promise.resolve(),
      },
    });
    const codes: string[] = [];
    for (let i = 0; i < 2; i++) {
      await overlapping.request({
        email: "a@b.co",
        purpose: "signin",
        onDeliver: (code) => {
          codes.push(code.expose());
        },
      });
    }
    const service = new EmailOtpService({ store });

    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: codes[1],
      }),
    ).toStrictEqual({ status: "success" });
    expect(
      await service.verify({
        email: "a@b.co",
        purpose: "signin",
        code: codes[0],
      }),
      "signing in with the newest code ends the older code's window",
    ).toStrictEqual({ status: "invalid" });
  });

  it("invalidateCode resolves for an unknown id", async () => {
    const { service } = makeService();
    expect(await service.invalidateCode(crypto.randomUUID())).toStrictEqual(
      undefined,
    );
  });

  it("hands onDeliver the stored record's id", async () => {
    const store = new MemoryOtpStore();
    const service = new EmailOtpService({ store });
    let deliveredId = "";
    const { id } = await service.request({
      email: "a@b.co",
      purpose: "signin",
      onDeliver: (_code, _expiresAt, codeId) => {
        deliveredId = codeId;
      },
    });
    expect(deliveredId).toStrictEqual(id);
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(id);
  });

  it("issues a different code per request", async () => {
    const { delivered, request } = makeService({ digits: 10 });
    await request("a@b.co");
    await request("a@b.co");
    expect(delivered[0].code === delivered[1].code).toStrictEqual(false);
  });

  it("throttles requests per (purpose, email) and throws rate_limited", async () => {
    const { delivered, request } = makeService({
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await request("a@b.co");
    await request("a@b.co");
    const err = await rejection(() => request("a@b.co"), IdentityError);
    expect(err.code).toStrictEqual("rate_limited");
    expect(typeof err.retryAfterMs).toStrictEqual("number");
    expect(delivered.length).toStrictEqual(2);

    await request("a@b.co", "step-up");
    await request("other@b.co");
    expect(delivered.length).toStrictEqual(4);
  });

  it("log-only mode never blocks a throttled request", async () => {
    const { delivered, request } = makeService({
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
      protectionMode: "log-only",
    });
    await request("a@b.co");
    await request("a@b.co");
    expect(delivered.length).toStrictEqual(2);
  });

  it("checks the limiter under the shared otp rate key", async () => {
    const keys: string[] = [];
    const rateLimiter: RateLimiter = {
      check: (key) => {
        keys.push(key);
        return Promise.resolve({
          allowed: true,
          remaining: 1,
          resetAt: 0,
          retryAfterMs: 0,
        });
      },
      reset: () => Promise.resolve(),
    };
    const { request } = makeService({ rateLimiter });
    await request("a@b.co");
    await request("a@b.co", "step-up");
    expect(keys).toStrictEqual([
      otpRateKey("signin", "a@b.co"),
      otpRateKey("step-up", "a@b.co"),
    ]);
  });

  it("treats casing variants of an email as one mailbox end to end", async () => {
    const { service, delivered, request } = makeService();
    await request("Foo@b.co");
    expect(
      await service.verify({
        email: "foo@b.co",
        purpose: "signin",
        code: delivered[0].code,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("invalidates a prior code across casing variants", async () => {
    const { service, delivered, request } = makeService();
    await request("Foo@b.co");
    await request("foo@b.co");
    expect(
      await service.verify({
        email: "FOO@B.CO",
        purpose: "signin",
        code: delivered[0].code,
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verify({
        email: "foo@b.co",
        purpose: "signin",
        code: delivered[1].code,
      }),
    ).toStrictEqual({ status: "success" });
  });

  it("shares one throttle window across casing variants of an email", async () => {
    const { delivered, request } = makeService({
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await request("Foo@b.co");
    await request("foo@b.co");
    const error = await rejection(() => request("FOO@B.CO"), IdentityError);
    expect(error.code).toStrictEqual("rate_limited");
    expect(delivered.length).toStrictEqual(2);
  });

  it("fails closed when the limiter itself throws under enforcement", async () => {
    const rateLimiter: RateLimiter = {
      check: () => Promise.reject(new Error("limiter down")),
      reset: () => Promise.resolve(),
    };
    const { delivered, store, request } = makeService({ rateLimiter });
    const error = await rejection(
      () => request("a@b.co"),
      IdentityError,
      "too many code requests",
    );
    expect(error.code).toStrictEqual("rate_limited");
    expect(delivered.length).toStrictEqual(0);
    expect(await store.findActive("a@b.co", "signin")).toStrictEqual(null);
  });

  it("lets a throwing limiter through in log-only mode", async () => {
    const rateLimiter: RateLimiter = {
      check: () => Promise.reject(new Error("limiter down")),
      reset: () => Promise.resolve(),
    };
    const { delivered, request } = makeService({
      rateLimiter,
      protectionMode: "log-only",
    });
    await request("a@b.co");
    expect(delivered.length).toStrictEqual(1);
  });
});

describe("EmailOtpService options", () => {
  const store = new MemoryOtpStore();
  it.each([
    [
      { digits: 0 },
      "EmailOtpService digits must be a positive integer of at most 64",
    ],
    [
      { digits: 65 },
      "EmailOtpService digits must be a positive integer of at most 64",
    ],
    [
      { digits: 6.5 },
      "EmailOtpService digits must be a positive integer of at most 64",
    ],
    [
      { maxAttempts: 0 },
      "EmailOtpService maxAttempts must be a positive integer",
    ],
    [
      { ttlMs: -1 },
      "EmailOtpService ttlMs must be a positive number of milliseconds",
    ],
    [
      { protectionMode: "enforced" as "enforce" },
      'EmailOtpService protectionMode must be "enforce" or "log-only", got "enforced"',
    ],
  ])("refuses %o", (options, message) => {
    expect(() => new EmailOtpService({ store, ...options })).toThrow(
      new TypeError(message),
    );
  });
});

describe("MemoryOtpStore", () => {
  function makeRecord(overrides?: Partial<OtpRecord>): OtpRecord {
    return {
      id: crypto.randomUUID(),
      email: "a@b.co",
      purpose: "signin",
      codeHash: "hash",
      expiresAt: Date.now() + 60_000,
      attempts: 0,
      maxAttempts: 5,
      createdAt: Date.now(),
      ...overrides,
    };
  }

  it("findActive returns the newest active record for (email, purpose)", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const older = makeRecord({ createdAt: 1 });
    const newer = makeRecord({ createdAt: 2 });
    await store.create(older);
    await store.create(newer);
    await store.create(makeRecord({ email: "x@b.co", createdAt: 3 }));
    await store.create(makeRecord({ purpose: "step-up", createdAt: 3 }));
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(
      newer.id,
    );
    expect(await store.findActive("ghost@b.co", "signin")).toStrictEqual(null);
  });

  it("consume deactivates one record", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const record = makeRecord();
    await store.create(record);
    await store.consume(record.id);
    expect(await store.findActive("a@b.co", "signin")).toStrictEqual(null);
  });

  it("consume retires the older records for the pair, not newer ones or other pairs", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const oldest = makeRecord({ createdAt: 1 });
    const claimed = makeRecord({ createdAt: 2 });
    const newer = makeRecord({ createdAt: 3 });
    const otherEmail = makeRecord({ email: "x@b.co", createdAt: 1 });
    const otherPurpose = makeRecord({ purpose: "step-up", createdAt: 1 });
    for (const record of [oldest, claimed, newer, otherEmail, otherPurpose]) {
      await store.create(record);
    }

    expect(await store.consume(claimed.id)).toStrictEqual(true);
    expect(await store.consume(oldest.id)).toStrictEqual(false);
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(
      newer.id,
    );
    expect((await store.findActive("x@b.co", "signin"))?.id).toStrictEqual(
      otherEmail.id,
    );
    expect((await store.findActive("a@b.co", "step-up"))?.id).toStrictEqual(
      otherPurpose.id,
    );
  });

  it("a consume that claims nothing retires nothing", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const older = makeRecord({ createdAt: 1 });
    const discarded = makeRecord({ createdAt: 2 });
    await store.create(older);
    await store.create(discarded);
    await store.invalidateById(discarded.id);

    expect(await store.consume(discarded.id)).toStrictEqual(false);
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(
      older.id,
    );
  });

  it("invalidateById deactivates one record, leaving the rest active", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const older = makeRecord({ createdAt: 1 });
    const newer = makeRecord({ createdAt: 2 });
    await store.create(older);
    await store.create(newer);

    await store.invalidateById(older.id);
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(
      newer.id,
    );

    await store.invalidateById("missing");
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(
      newer.id,
    );
  });

  it("invalidate deactivates every record for (email, purpose) only", async () => {
    const store: OtpStore = new MemoryOtpStore();
    await store.create(makeRecord({ createdAt: 1 }));
    await store.create(makeRecord({ createdAt: 2 }));
    const other = makeRecord({ email: "x@b.co" });
    await store.create(other);
    await store.invalidate("a@b.co", "signin");
    expect(await store.findActive("a@b.co", "signin")).toStrictEqual(null);
    expect((await store.findActive("x@b.co", "signin"))?.id).toStrictEqual(
      other.id,
    );
  });

  it("recordAttempt increments and returns the count; unknown id returns 0", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const record = makeRecord();
    await store.create(record);
    expect(await store.recordAttempt(record.id)).toStrictEqual(1);
    expect(await store.recordAttempt(record.id)).toStrictEqual(2);
    expect(
      (await store.findActive("a@b.co", "signin"))?.attempts,
    ).toStrictEqual(2);
    expect(await store.recordAttempt("missing")).toStrictEqual(0);
  });

  it("still returns an expired record so the service can report expiry", async () => {
    const store: OtpStore = new MemoryOtpStore();
    const record = makeRecord({ expiresAt: Date.now() - 1 });
    await store.create(record);
    expect((await store.findActive("a@b.co", "signin"))?.id).toStrictEqual(
      record.id,
    );
  });
});
