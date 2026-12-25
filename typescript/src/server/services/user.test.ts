import { describe, expect, it } from "vitest";
import { generateSalt, hashPassword, verifyPassword } from "./user.ts";
import * as identity from "../../identity/password.ts";

describe("generateSalt", () => {
  it("should generate hex string with specified length", () => {
    const salt = generateSalt(32);
    expect(salt.length).toBe(64);
  });
});

describe("verifyPassword", () => {
  it("should return false for incorrect salt", async () => {
    const password = "mysecretpassword";
    const originalSalt = generateSalt();
    const hash = await hashPassword(password, originalSalt);
    const differentSalt = generateSalt();

    const result = await verifyPassword(password, differentSalt, hash);
    expect(result).toBe(false);
  });

  it("should work with empty password", async () => {
    const password = "";
    const salt = generateSalt();
    const hash = await hashPassword(password, salt);

    const result = await verifyPassword(password, salt, hash);
    expect(result).toBe(true);
  });

  it("should work with unicode characters", async () => {
    const password = "pässwörd🔐";
    const salt = generateSalt();
    const hash = await hashPassword(password, salt);

    const result = await verifyPassword(password, salt, hash);
    expect(result).toBe(true);
  });
});

describe("password hashing entrypoints", () => {
  it("shares one implementation with the identity layer, so a credential minted at one entrypoint verifies at the other", async () => {
    expect(hashPassword).toBe(identity.hashPassword);
    expect(verifyPassword).toBe(identity.verifyPassword);
    expect(generateSalt).toBe(identity.generateSalt);

    const credential = await new identity.PasswordIdentityService().hash(
      "mysecretpassword",
    );
    expect(
      await verifyPassword(
        "mysecretpassword",
        credential.salt,
        credential.hash,
        credential.params?.iterations,
      ),
    ).toBe(true);
  });
});
