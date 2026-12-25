import { describe, expect, it } from "vitest";
import { decodeBase64Url } from "./_encoding.ts";
import type { ChallengeMethod, ChallengeMethods } from "./pkce.ts";
import {
  challengeMethods,
  CODE_VERIFIER_PATTERN,
  generateCodeChallenge,
  generateCodeVerifier,
  getChallengeMethod,
  validateCodeChallenge,
  verifyCodeChallenge,
} from "./pkce.ts";

const INHERITED_MEMBER_NAMES = [
  "toString",
  "valueOf",
  "constructor",
  "hasOwnProperty",
  "isPrototypeOf",
  "__proto__",
];

describe("PKCE", () => {
  describe("generateCodeVerifier", () => {
    it("should generate a 43 character string", () => {
      const verifier = generateCodeVerifier();
      expect(verifier.length).toBe(43);
    });

    it("should generate base64url-encoded data", () => {
      const verifier = generateCodeVerifier();
      const decoded = decodeBase64Url(verifier);
      expect(decoded.length).toStrictEqual(32);
    });

    it("should generate unique verifiers", () => {
      const verifier1 = generateCodeVerifier();
      const verifier2 = generateCodeVerifier();
      expect(verifier1 !== verifier2).toBe(true);
    });
  });

  describe("challengeMethods", () => {
    describe("S256", () => {
      it("should match RFC 7636 Appendix B test vector", async () => {
        // Test vector from https://datatracker.ietf.org/doc/html/rfc7636#appendix-B
        const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        const challenge = await challengeMethods.S256(verifier);
        expect(challenge).toStrictEqual(expectedChallenge);
      });

      it("should generate different challenges for different verifiers", async () => {
        const challenge1 = await challengeMethods.S256("verifier1");
        const challenge2 = await challengeMethods.S256("verifier2");
        expect(challenge1 !== challenge2).toBe(true);
      });
    });
  });

  describe("verifyCodeChallenge", () => {
    it("should return true for matching verifier and challenge", async () => {
      const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
      const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
      const result = await verifyCodeChallenge(verifier, challenge);
      expect(result).toBe(true);
    });

    it("should return false for non-matching verifier and challenge", async () => {
      const verifier = "wrong-verifier";
      const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
      const result = await verifyCodeChallenge(verifier, challenge);
      expect(result).toBe(false);
    });

    it("rejects every challenge method name inherited from Object.prototype", async () => {
      const verifier = generateCodeVerifier();
      for (const method of INHERITED_MEMBER_NAMES) {
        expect(
          await verifyCodeChallenge(verifier, "[object Undefined]", method),
          method,
        ).toBe(false);
      }
    });

    it("returns false rather than throwing for an unknown challenge method", async () => {
      const verifier = generateCodeVerifier();
      expect(await verifyCodeChallenge(verifier, "challenge", "plain")).toBe(
        false,
      );
    });
  });

  describe("getChallengeMethod", () => {
    it("resolves an own callable method by name", () => {
      expect(getChallengeMethod(challengeMethods, "S256")).toBe(
        challengeMethods.S256,
      );
    });

    it("defaults to S256 when no method is named", () => {
      expect(getChallengeMethod(challengeMethods)).toBe(challengeMethods.S256);
      expect(getChallengeMethod(challengeMethods, null)).toBe(
        challengeMethods.S256,
      );
    });

    it("resolves a method a consumer added to their own map", () => {
      const custom: ChallengeMethod = (verifier) => Promise.resolve(verifier);
      const methods: ChallengeMethods = { custom };
      expect(getChallengeMethod(methods, "custom")).toBe(custom);
    });

    it("resolves nothing for a name inherited from Object.prototype", () => {
      const methods: ChallengeMethods = { S256: challengeMethods.S256 };
      for (const name of INHERITED_MEMBER_NAMES) {
        expect(getChallengeMethod(challengeMethods, name), name).toBe(
          undefined,
        );
        expect(getChallengeMethod(methods, name), name).toBe(undefined);
      }
    });

    it("resolves nothing for a name the map does not hold", () => {
      expect(getChallengeMethod(challengeMethods, "plain")).toBe(undefined);
    });
  });

  describe("CODE_VERIFIER constants", () => {
    it("should have correct pattern per RFC 7636", () => {
      expect(CODE_VERIFIER_PATTERN.test("abcABC123-._~")).toBe(true);
      expect(CODE_VERIFIER_PATTERN.test("invalid chars!")).toBe(false);
      expect(CODE_VERIFIER_PATTERN.test("has space")).toBe(false);
    });
  });

  describe("validateCodeChallenge", () => {
    it("accepts an S256 challenge, which is 43 base64url characters", async () => {
      const challenge = await generateCodeChallenge(generateCodeVerifier());
      expect(validateCodeChallenge(challenge, "S256")).toBe(true);
    });

    it("rejects an S256 challenge shorter than 43 characters", () => {
      expect(validateCodeChallenge("a".repeat(42), "S256")).toBe(false);
    });

    it("rejects an S256 challenge longer than 128 characters", () => {
      expect(validateCodeChallenge("a".repeat(129), "S256")).toBe(false);
    });

    it("rejects an S256 challenge holding a character outside the unreserved set", () => {
      expect(validateCodeChallenge("a".repeat(42) + "!", "S256")).toBe(false);
    });

    it("holds a plain challenge to the same shape as the verifier it repeats", () => {
      expect(validateCodeChallenge("a".repeat(43), "plain")).toBe(true);
      expect(validateCodeChallenge("short", "plain")).toBe(false);
    });

    it("validates against S256 when no method is named", () => {
      expect(validateCodeChallenge("a".repeat(43))).toBe(true);
      expect(validateCodeChallenge("short")).toBe(false);
      expect(validateCodeChallenge("short", null)).toBe(false);
    });

    it("leaves the shape to the server for a method RFC 7636 does not define", () => {
      expect(validateCodeChallenge("short", "first-8")).toBe(true);
      expect(validateCodeChallenge("", "first-8")).toBe(true);
    });
  });
});
