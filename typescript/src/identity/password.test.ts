import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_PBKDF2_ITERATIONS,
  generateSalt,
  hashPassword,
  LEGACY_PBKDF2_ITERATIONS,
  PasswordIdentityService,
  PBKDF2_SHA256,
  verifyPassword,
} from "./password.ts";

describe("PasswordIdentityService", () => {
  const passwords = new PasswordIdentityService();

  it("hashes to a hex digest + salt", async () => {
    const cred = await passwords.hash("hunter2hunter2");
    expect(/^[0-9a-f]{64}$/.test(cred.hash)).toStrictEqual(true);
    expect(/^[0-9a-f]{32}$/.test(cred.salt)).toStrictEqual(true);
  });

  it("verifies the correct password and rejects a wrong one", async () => {
    const cred = await passwords.hash("correct horse");
    expect(await passwords.verify("correct horse", cred)).toStrictEqual(true);
    expect(await passwords.verify("Correct Horse", cred)).toStrictEqual(false);
    expect(await passwords.verify("", cred)).toStrictEqual(false);
  });

  it("uses a fresh salt per hash (no deterministic output)", async () => {
    const a = await passwords.hash("same-password");
    const b = await passwords.hash("same-password");
    expect(a.salt).not.toStrictEqual(b.salt);
    expect(a.hash).not.toStrictEqual(b.hash);
    expect(await passwords.verify("same-password", a)).toStrictEqual(true);
    expect(await passwords.verify("same-password", b)).toStrictEqual(true);
  });

  it("records the algorithm and iteration count it minted a credential with", async () => {
    const cred = await passwords.hash("hunter2hunter2");
    expect(cred.params).toStrictEqual({
      algorithm: PBKDF2_SHA256,
      iterations: DEFAULT_PBKDF2_ITERATIONS,
    });
  });

  it("mints at 600000 iterations by default", () => {
    expect(DEFAULT_PBKDF2_ITERATIONS).toStrictEqual(600_000);
    expect(new PasswordIdentityService().iterations).toStrictEqual(600_000);
  });

  it("mints at a configured iteration count when one is supplied", async () => {
    const custom = new PasswordIdentityService({ iterations: 120_000 });
    const cred = await custom.hash("hunter2hunter2");
    expect(cred.params?.iterations).toStrictEqual(120_000);
    expect(await custom.verify("hunter2hunter2", cred)).toStrictEqual(true);
    expect(await custom.verify("wrong-password", cred)).toStrictEqual(false);
  });

  it("verifies a credential stored without params as the original 100000-iteration PBKDF2", async () => {
    const salt = generateSalt();
    const legacy = {
      salt,
      hash: await hashPassword("hunter2hunter2", salt, 100_000),
    };
    expect(await passwords.verify("hunter2hunter2", legacy)).toStrictEqual(
      true,
    );
    expect(await passwords.verify("wrong-password", legacy)).toStrictEqual(
      false,
    );
  });

  it("fills lower-cost verification to the current PBKDF2 work budget", async () => {
    const salt = "equalization-test-salt";
    const credential = {
      salt,
      hash: await hashPassword("right-password", salt, 2),
      params: { algorithm: PBKDF2_SHA256, iterations: 2 },
    };
    const current = new PasswordIdentityService({ iterations: 6 });
    using deriveBits = vi.spyOn(crypto.subtle, "deriveBits");

    expect(await current.verify("wrong-password", credential)).toStrictEqual(
      false,
    );
    expect(
      deriveBits.mock.calls.map(
        ([algorithm]) => (algorithm as Pbkdf2Params).iterations,
      ),
    ).toStrictEqual([2, 5]);
    deriveBits.mockClear();

    expect(await current.verify("right-password", credential)).toStrictEqual(
      true,
    );
    expect(
      deriveBits.mock.calls.map(
        ([algorithm]) => (algorithm as Pbkdf2Params).iterations,
      ),
    ).toStrictEqual([2, 5]);
    deriveBits.mockClear();

    await current.hash("new-password");
    expect(
      deriveBits.mock.calls.map(
        ([algorithm]) => (algorithm as Pbkdf2Params).iterations,
      ),
    ).toStrictEqual([6, 1]);
  });

  it("reports a params-less credential as needing a rehash, and a freshly minted one as not", async () => {
    const salt = generateSalt();
    expect(
      passwords.needsRehash({
        salt,
        hash: await hashPassword("hunter2hunter2", salt, 100_000),
      }),
    ).toStrictEqual(true);
    expect(
      passwords.needsRehash(await passwords.hash("hunter2hunter2")),
    ).toBeFalsy();
  });

  it("reports a credential minted at a lower work factor as needing a rehash", async () => {
    const weak = new PasswordIdentityService({ iterations: 120_000 });
    expect(
      passwords.needsRehash(await weak.hash("hunter2hunter2")),
    ).toStrictEqual(true);
    expect(
      weak.needsRehash(await passwords.hash("hunter2hunter2")),
    ).toBeFalsy();
  });

  it("refuses a credential recorded under an algorithm it does not implement", async () => {
    const cred = await passwords.hash("hunter2hunter2");
    expect(
      await passwords.verify("hunter2hunter2", {
        ...cred,
        params: { algorithm: "argon2id", iterations: 3 },
      }),
    ).toStrictEqual(false);
  });

  it("keeps hashPassword and verifyPassword agreeing on the same default", async () => {
    const salt = generateSalt();
    const hash = await hashPassword("hunter2hunter2", salt);
    expect(await verifyPassword("hunter2hunter2", salt, hash)).toStrictEqual(
      true,
    );
    expect(
      await verifyPassword(
        "hunter2hunter2",
        salt,
        hash,
        LEGACY_PBKDF2_ITERATIONS,
      ),
    ).toStrictEqual(false);
  });
});

describe("mixed native credentials", () => {
  it("limits untrusted iteration counts before dispatch", async () => {
    const pb = new PasswordIdentityService({ iterations: 2 });
    const row = await pb.hash("example");
    using derive = vi
      .spyOn(crypto.subtle, "deriveBits")
      .mockResolvedValue(new ArrayBuffer(32));
    for (const iterations of [10_000_000, 10_000_001]) {
      derive.mockClear();
      expect(
        await pb.verify("example", {
          ...row,
          hash: "0".repeat(64),
          params: { algorithm: PBKDF2_SHA256, iterations },
        }),
      ).toBe(iterations === 10_000_000);
      expect((derive.mock.calls[0]![0] as Pbkdf2Params).iterations).toBe(
        iterations === 10_000_000 ? iterations : 2,
      );
    }
  });
  it("bounds stored cost before deriving and refuses conflicting policies", async () => {
    expect(() =>
      PasswordIdentityService.mixed({
        write: "argon2id",
        migrateFromArgon2id: true,
      }),
    ).toThrow(TypeError);
    if (typeof (await import("node:crypto")).argon2 !== "function") {
      expect(() => PasswordIdentityService.argon2id()).toThrow("Node 24.7");
      return;
    }
    expect(() =>
      PasswordIdentityService.mixed({ iterations: 10_000_001 }),
    ).toThrow(RangeError);
    const reader = PasswordIdentityService.mixed({ iterations: 1 });
    const forward = PasswordIdentityService.mixed({
      write: "argon2id",
      iterations: 1,
    });
    for (const [memory, hash] of [
      [
        19456,
        "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250",
      ],
      [
        65536,
        "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e",
      ],
    ] as const) {
      const row = {
        hash,
        salt: "00112233445566778899aabbccddeeff",
        params: {
          algorithm: "argon2id",
          iterations: 2,
          settings: `v=19,m=${memory},p=1`,
        },
      };
      expect(await forward.verify("forest owl", row)).toBe(true);
      expect(forward.needsRehash(row)).toBe(memory === 19456);
    }
    const password = "forest owl";
    const c = await reader.hash(password);
    expect(
      await reader.verify(password, {
        ...c,
        params: { algorithm: PBKDF2_SHA256, iterations: 1, settings: null },
      }),
    ).toBe(true);
    for (const params of [
      { algorithm: "pbkdf2-sha256", iterations: 10000001 },
      { algorithm: "pbkdf2-sha256", iterations: 1, settings: "other" },
      { algorithm: "unknown", iterations: 1 },
    ]) {
      expect(await reader.verify(password, { ...c, params })).toBe(false);
    }
    const argon = PasswordIdentityService.argon2id();
    const row = await argon.hash(password);
    expect(await argon.verify(password, { ...row, hash: "abc" })).toBe(false);
    expect(
      await argon.verify(password, {
        ...row,
        params: { algorithm: "argon2id", iterations: 2 },
      }),
    ).toBe(false);
    for (const settings of [
      "v=19,m=99999999,p=1",
      "v=16,m=32768,p=1",
      "v=19,m=32768,p=9",
    ]) {
      expect(
        await reader.verify(password, {
          ...row,
          params: { algorithm: "argon2id", iterations: 2, settings },
        }),
      ).toBe(false);
    }
    expect(
      await reader.verify(password, { ...row, salt: row.salt + "00" }),
    ).toBe(false);
  });
});

it("keeps both derivations in one slot and releases it on failure", async () => {
  const hasher = new PasswordIdentityService({ iterations: 2 });
  using derive = vi.spyOn(crypto.subtle, "deriveBits");
  derive.mockRejectedValueOnce(new Error("test provider offline"));
  await expect(hasher.hash("test")).rejects.toThrow("test provider offline");
  derive.mockClear();
  await Promise.all(
    ["one", "two", "three"].map((password) => hasher.hash(password)),
  );
  expect(
    derive.mock.calls
      .map(([algorithm]) => (algorithm as Pbkdf2Params).iterations)
      .slice(0, 3),
  ).toStrictEqual([2, 2, 1]);
});
