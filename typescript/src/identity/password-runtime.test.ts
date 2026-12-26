import type * as nodeCrypto from "node:crypto";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

vi.mock("node:crypto", () => {
  throw new Error("node:crypto unavailable");
});

beforeEach(async () => {
  const { timingSafeEqual } =
    await vi.importActual<typeof nodeCrypto>("node:crypto");
  const { subtle } = crypto;
  vi.stubGlobal("crypto", {
    getRandomValues: crypto.getRandomValues.bind(crypto),
    subtle: {
      importKey: subtle.importKey.bind(subtle),
      deriveBits: subtle.deriveBits.bind(subtle),
      timingSafeEqual,
    },
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
});

it("checks memory-store passwords using the runtime's native comparison without Node", async () => {
  const { MemoryUserService } = await import("../testing/mod.ts");
  const users = new MemoryUserService();
  await users.add({ id: "1", username: "ada" }, "correct");
  expect(await users.getAuthenticated("ada", "correct")).toMatchObject({
    id: "1",
  });
  expect(await users.getAuthenticated("ada", "wrong")).toBeUndefined();
});

it("checks imported passwords using the runtime's native comparison without Node", async () => {
  const { pbkdf2Verifier } = await import("./migration.ts");
  const hash =
    "pbkdf2_sha256$10000$runtime-test$CA4p2EvtafkSf4zHv4BoePMVavnw6+tuIV2wt06binw=";
  const verifier = pbkdf2Verifier();
  expect(await verifier.verify("password", hash)).toBe(true);
  expect(await verifier.verify("wrong", hash)).toBe(false);
});
