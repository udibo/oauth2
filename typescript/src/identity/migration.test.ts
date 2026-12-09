import { assert, describe, expect, it, vi } from "vitest";
import { decodeBase64 } from "../utils/_encoding.ts";
import {
  findLegacyVerifier,
  type LegacyPasswordVerifier,
  parsePhc,
  PasswordNotCheckedError,
  pbkdf2Verifier,
  verifyLegacyPassword,
} from "./migration.ts";

vi.mock("../utils/_encoding.ts", async (importOriginal) => {
  const actual = await importOriginal<{ decodeBase64: typeof decodeBase64 }>();
  return { ...actual, decodeBase64: vi.fn(actual.decodeBase64) };
});

const DJANGO_PASSWORD = "correct horse battery staple";
const DJANGO_HASH =
  "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=";
const PHC_HASH =
  "$pbkdf2-sha256$i=100000$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ";

describe("pbkdf2Verifier", () => {
  const verifier = pbkdf2Verifier();

  it("has a default id", () => {
    expect(verifier.id).toStrictEqual("pbkdf2");
    expect(pbkdf2Verifier({ id: "django" }).id).toStrictEqual("django");
  });

  it("verifies a correct Django-format password", async () => {
    assert(verifier.canVerify(DJANGO_HASH));
    assert(await verifier.verify(DJANGO_PASSWORD, DJANGO_HASH));
  });

  it("rejects a wrong password against a Django hash", async () => {
    expect(await verifier.verify("wrong password", DJANGO_HASH)).toBeFalsy();
  });

  it("verifies a correct PHC-format password", async () => {
    assert(verifier.canVerify(PHC_HASH));
    assert(await verifier.verify(DJANGO_PASSWORD, PHC_HASH));
    expect(await verifier.verify("nope", PHC_HASH)).toBeFalsy();
  });

  it("verifies passlib's PBKDF2 hashes, whose salt and checksum write . for +", async () => {
    for (const [password, hash] of [
      [
        "password",
        "$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M",
      ],
      [
        "correct horse battery staple",
        "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
      ],
      [
        "correct horse battery staple",
        "$pbkdf2-sha512$25000$ep1XkerBkkQ9nEqf2h7GMA$OHC.QKuoWT.0XCH3ZICo1XISuV8XWl0/QCT9n37aobxKzOdjc1zmFFVaM0XiKLGJcOV8vojkMdu6SrOpqMcH7Q",
      ],
      [
        "correct horse battery staple",
        "$pbkdf2$131000$wReUNvFYXAr3uXZKEzChSw$o/M4.bR5yaQYiGcm4royyrwt4ds",
      ],
    ]) {
      assert(verifier.canVerify(hash), hash);
      assert(await verifier.verify(password, hash), hash);
      expect(await verifier.verify("wrong password", hash), hash).toBe(false);
    }
  });

  it("declines a passlib-shaped hash with malformed rounds, digest, fields or checksum", async () => {
    for (const hash of [
      "$pbkdf2-sha256$029000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
      "$pbkdf2-sha256$0$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
      "$pbkdf2-sha256$2000001$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
      "$pbkdf2-md5$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
      "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk$extra",
      "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EF",
      "$pbkdf2-sha256$29000$abcde$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
      "$pbkdf2-sha256$29000$SZSo+P6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
    ]) {
      expect(verifier.canVerify(hash), hash).toBe(false);
      expect(await verifier.verify(DJANGO_PASSWORD, hash), hash).toBe(false);
    }
  });

  it("canVerify is false for malformed or foreign hashes", () => {
    expect(verifier.canVerify("$2b$12$abcdefghijklmnopqrstuv")).toBeFalsy();
    expect(
      verifier.canVerify("pbkdf2_sha256$notanumber$salt$aGFzaA=="),
    ).toBeFalsy();
    expect(verifier.canVerify("pbkdf2_sha256$100000$salt")).toBeFalsy();
    expect(verifier.canVerify("pbkdf2_md5$1000$salt$aGFzaA==")).toBeFalsy();
    expect(verifier.canVerify("plaintext")).toBeFalsy();
    expect(verifier.canVerify("")).toBeFalsy();
  });

  it("verify returns false (never throws) for a hash it can't parse", async () => {
    expect(await verifier.verify(DJANGO_PASSWORD, "garbage")).toBeFalsy();
  });

  it("rejects a hash with an empty/short checksum (no universal password)", async () => {
    const empty = "pbkdf2_sha256$100000$saltysaltZ12$";
    expect(
      verifier.canVerify(empty),
      "an empty checksum must not parse",
    ).toBeFalsy();
    expect(
      await verifier.verify("anything", empty),
      "an empty stored hash must never authenticate any password",
    ).toBeFalsy();
    // A short but non-empty checksum (8 bytes) is below the floor.
    const short = "pbkdf2_sha256$100000$saltysaltZ12$aGFzaGhhc2g=";
    expect(verifier.canVerify(short)).toBeFalsy();
  });

  it("bounds iterations times checksum blocks, which is what a derive costs", async () => {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(DJANGO_PASSWORD),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: new TextEncoder().encode("saltysaltZ12"),
        iterations: 10_000,
      },
      key,
      64 * 8,
    );
    const twoBlocks = `pbkdf2_sha256$10000$saltysaltZ12$${Buffer.from(bits).toString("base64")}`;
    const checksum = (bytes: number) =>
      Buffer.alloc(bytes, 7).toString("base64");

    expect(verifier.canVerify(twoBlocks)).toStrictEqual(true);
    expect(await verifier.verify(DJANGO_PASSWORD, twoBlocks)).toStrictEqual(
      true,
    );
    expect(
      verifier.canVerify(`pbkdf2_sha256$1000000$saltysaltZ12$${checksum(64)}`),
    ).toStrictEqual(true);
    expect(
      verifier.canVerify(`pbkdf2_sha256$1000001$saltysaltZ12$${checksum(64)}`),
    ).toStrictEqual(false);
    expect(
      verifier.canVerify(`pbkdf2_sha256$2000000$saltysaltZ12$${checksum(32)}`),
    ).toStrictEqual(true);
    expect(
      verifier.canVerify(`pbkdf2_sha256$2000001$saltysaltZ12$${checksum(32)}`),
    ).toStrictEqual(false);
    expect(
      verifier.canVerify(`pbkdf2_sha1$500001$saltysaltZ12$${checksum(64)}`),
      "a SHA-1 checksum of 64 bytes is four derives",
    ).toStrictEqual(false);
  });

  it("counts a SHA-512 iteration as two and a SHA-1 iteration as one", () => {
    const checksum = (bytes: number) =>
      Buffer.alloc(bytes, 7).toString("base64");

    expect(
      verifier.canVerify(`pbkdf2_sha512$1000000$saltysaltZ12$${checksum(64)}`),
    ).toStrictEqual(true);
    expect(
      verifier.canVerify(`pbkdf2_sha512$1000001$saltysaltZ12$${checksum(64)}`),
    ).toStrictEqual(false);
    expect(
      verifier.canVerify(`pbkdf2_sha1$2000000$saltysaltZ12$${checksum(20)}`),
    ).toStrictEqual(true);
    expect(
      verifier.canVerify(`pbkdf2_sha1$2000001$saltysaltZ12$${checksum(20)}`),
    ).toStrictEqual(false);
    expect(
      verifier.canVerify(`pbkdf2_sha1$666666$saltysaltZ12$${checksum(60)}`),
    ).toStrictEqual(true);
    expect(
      verifier.canVerify(`pbkdf2_sha1$666667$saltysaltZ12$${checksum(60)}`),
    ).toStrictEqual(false);
  });

  it("verifies Django 6.0's default 1,200,000 iterations and the 1,800,000 on Django's main branch", async () => {
    const django60 =
      "pbkdf2_sha256$1200000$saltysaltZ12$C9Ifu/vf0K7rJtbR8AmpoVjsmuYPx6DNvrPlgF9JKWc=";
    const djangoMain =
      "pbkdf2_sha256$1800000$saltysaltZ12$0KmWmJyDys3Z8//2oLAh7w4d3jPTAc+YCm331V4cTxI=";

    expect(await verifier.verify(DJANGO_PASSWORD, django60)).toStrictEqual(
      true,
    );
    expect(await verifier.verify(DJANGO_PASSWORD, djangoMain)).toStrictEqual(
      true,
    );
  });

  it("declines a checksum over 64 bytes or a salt over 1 KiB, whatever the iterations", async () => {
    const checksum = (bytes: number) =>
      Buffer.alloc(bytes, 7).toString("base64");
    const phcSalt = (bytes: number) =>
      Buffer.alloc(bytes, 3).toString("base64").replace(/=+$/, "");
    const declined = [
      `pbkdf2_sha256$1$saltysaltZ12$${checksum(65)}`,
      `pbkdf2_sha256$1$saltysaltZ12$${checksum(1024 * 1024)}`,
      `$pbkdf2-sha256$i=1$${phcSalt(1025)}$${checksum(32)}`,
      `$pbkdf2-sha256$i=1$${phcSalt(64 * 1024)}$${checksum(32)}`,
      `pbkdf2_sha256$1$${"s".repeat(1025)}$${checksum(32)}`,
    ];
    for (const hash of declined) {
      expect(verifier.canVerify(hash), hash.slice(0, 40)).toStrictEqual(false);
      expect(await verifier.verify(DJANGO_PASSWORD, hash)).toStrictEqual(false);
    }
    expect(
      verifier.canVerify(`$pbkdf2-sha256$i=1$${phcSalt(1024)}$${checksum(32)}`),
    ).toStrictEqual(true);
  });

  it("declines a stored string over 2,048 characters before decoding any of it", async () => {
    const long = [
      `pbkdf2_sha256$1$saltysaltZ12$${"A".repeat(2020)}`,
      `$pbkdf2-sha256$i=1$${"A".repeat(2030)}$${"A".repeat(43)}`,
    ];
    vi.mocked(decodeBase64).mockClear();
    for (const hash of long) {
      expect(verifier.canVerify(hash)).toStrictEqual(false);
      expect(await verifier.verify(DJANGO_PASSWORD, hash)).toStrictEqual(false);
    }
    expect(decodeBase64).not.toHaveBeenCalled();
  });

  it("rejects an implausibly high iteration count (DoS guard)", () => {
    const huge =
      "pbkdf2_sha256$99999999999$saltysaltZ12$" +
      "EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=";
    expect(
      verifier.canVerify(huge),
      "an unbounded iteration count must be rejected before deriveBits",
    ).toBeFalsy();
  });
});

describe("parsePhc", () => {
  it("parses an argon2id string with version, params, salt, and hash", () => {
    const parsed = parsePhc(
      "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$c29tZWhhc2g",
    );
    assert(parsed);
    expect(parsed.id).toStrictEqual("argon2id");
    expect(parsed.version).toStrictEqual(19);
    expect(parsed.params).toStrictEqual({ m: "65536", t: "3", p: "4" });
    expect(new TextDecoder().decode(parsed.salt)).toStrictEqual("somesalt");
    expect(new TextDecoder().decode(parsed.hash)).toStrictEqual("somehash");
  });

  it("parses a params-less string", () => {
    const parsed = parsePhc("$scrypt$c29tZXNhbHQ$c29tZWhhc2g");
    assert(parsed);
    expect(parsed.id).toStrictEqual("scrypt");
    expect(parsed.version).toStrictEqual(undefined);
    expect(parsed.params).toStrictEqual({});
    assert(parsed.salt);
    assert(parsed.hash);
  });

  it("returns null for non-PHC input", () => {
    expect(parsePhc("not-a-phc-string")).toStrictEqual(null);
    expect(parsePhc("")).toStrictEqual(null);
    expect(parsePhc("$")).toStrictEqual(null);
  });
});

describe("findLegacyVerifier / verifyLegacyPassword", () => {
  const bcryptish: LegacyPasswordVerifier = {
    id: "bcrypt",
    canVerify: (phc) => phc.startsWith("$2"),
    verify: (password) => Promise.resolve(password === "secret"),
  };
  const throwing: LegacyPasswordVerifier = {
    id: "boom",
    canVerify: () => {
      throw new Error("bad connector");
    },
    verify: () => Promise.resolve(true),
  };
  const verifiers = [pbkdf2Verifier(), bcryptish];

  it("selects the verifier whose canVerify matches", () => {
    expect(findLegacyVerifier(verifiers, DJANGO_HASH)?.id).toStrictEqual(
      "pbkdf2",
    );
    expect(findLegacyVerifier(verifiers, "$2b$12$xyz")?.id).toStrictEqual(
      "bcrypt",
    );
    expect(findLegacyVerifier(verifiers, "$argon2id$x")).toStrictEqual(
      undefined,
    );
  });

  it("skips a verifier that throws from canVerify", () => {
    expect(
      findLegacyVerifier([throwing, bcryptish], "$2b$x")?.id,
    ).toStrictEqual("bcrypt");
  });

  it("verifyLegacyPassword routes to the matching verifier", async () => {
    assert(await verifyLegacyPassword(verifiers, DJANGO_PASSWORD, DJANGO_HASH));
    assert(await verifyLegacyPassword(verifiers, "secret", "$2b$12$x"));
    expect(
      await verifyLegacyPassword(verifiers, "nope", "$2b$12$x"),
    ).toBeFalsy();
  });

  it("verifyLegacyPassword rethrows a password that was not checked rather than reporting it wrong", async () => {
    const unchecked: LegacyPasswordVerifier = {
      id: "remote",
      canVerify: (phc) => phc.startsWith("remote$"),
      verify: () => Promise.reject(new PasswordNotCheckedError("budget spent")),
    };

    const error = await verifyLegacyPassword(
      [unchecked],
      "secret",
      "remote$x",
    ).catch((thrown: unknown) => thrown);

    expect(error).toBeInstanceOf(PasswordNotCheckedError);
    expect((error as Error).name).toStrictEqual("PasswordNotCheckedError");
  });

  it("PasswordNotCheckedError names itself and carries no password by default", () => {
    const error = new PasswordNotCheckedError();
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toStrictEqual("PasswordNotCheckedError");
    expect(error.message).toStrictEqual("password not checked");
  });

  it("verifyLegacyPassword still resolves false when a verifier throws anything else", async () => {
    const broken: LegacyPasswordVerifier = {
      id: "broken",
      canVerify: () => true,
      verify: () => Promise.reject(new Error("malformed")),
    };

    expect(await verifyLegacyPassword([broken], "secret", "$x")).toStrictEqual(
      false,
    );
  });

  it("returns false when no verifier claims the hash — scrypt is BYO, not built-in", async () => {
    expect(
      findLegacyVerifier([pbkdf2Verifier()], "$scrypt$ln=16$c2FsdA$aGFzaA"),
    ).toStrictEqual(undefined);
    expect(
      await verifyLegacyPassword(
        [pbkdf2Verifier()],
        "any",
        "$scrypt$ln=16$c2FsdA$aGFzaA",
      ),
    ).toBeFalsy();
  });
});
