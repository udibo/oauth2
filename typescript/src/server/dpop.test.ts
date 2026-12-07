import { describe, expect, it, vi } from "vitest";
import { InvalidDpopProofError, UseDpopNonceError } from "../errors.ts";
import { base64urlEncode } from "../utils/crypto.ts";
import {
  accessTokenHash,
  createProof,
  generateProofKey,
  type ProofKey,
} from "./_test_dpop.ts";
import {
  type DpopOptions,
  type DpopProofTarget,
  MemoryDpopReplayStore,
  verifyDpopProof,
} from "./dpop.ts";

const target: DpopProofTarget = {
  method: "POST",
  url: "https://auth.example.com/token",
};

function options(overrides: Partial<DpopOptions> = {}): DpopOptions {
  return { replayStore: new MemoryDpopReplayStore(), ...overrides };
}

function headersWith(proof: string): Headers {
  return new Headers({ DPoP: proof });
}

async function proofFor(
  key: ProofKey,
  claims: Record<string, unknown> = {},
  header: Record<string, unknown> = {},
): Promise<Headers> {
  return headersWith(
    await createProof(
      key,
      { htm: "POST", htu: "https://auth.example.com/token", ...claims },
      header,
    ),
  );
}

async function refusal(
  promise: Promise<unknown>,
): Promise<{ name: string; message: string; error: unknown }> {
  const error = await promise.then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toBeInstanceOf(Error);
  const { name, message } = error as Error;
  return { name, message, error };
}

describe("verifyDpopProof", () => {
  it("resolves undefined when the request carries no proof", async () => {
    expect(
      await verifyDpopProof(new Headers(), target, options()),
    ).toBeUndefined();
  });

  it("accepts a valid proof and returns its key thumbprint", async () => {
    const key = await generateProofKey();
    const proof = await verifyDpopProof(await proofFor(key), target, options());
    expect(proof).toEqual({ jkt: key.jkt, jwk: key.publicJwk });
  });

  it("matches htu after normalizing case, default port and query", async () => {
    const key = await generateProofKey();
    const headers = await proofFor(key, {
      htu: "HTTPS://Auth.Example.com:443/token?ignored=1#frag",
    });
    expect((await verifyDpopProof(headers, target, options()))?.jkt).toBe(
      key.jkt,
    );
  });

  it.each([
    ["wrong htm", { htm: "GET" }, "htm does not match"],
    ["wrong htu path", { htu: "https://auth.example.com/other" }, "htu"],
    ["wrong htu host", { htu: "https://evil.example.com/token" }, "htu"],
    ["non-http htu", { htu: "ftp://auth.example.com/token" }, "htu"],
    ["unparseable htu", { htu: "not a url" }, "htu"],
    ["missing jti", { jti: "" }, "jti"],
    ["overlong jti", { jti: "j".repeat(257) }, "jti"],
    ["non-string jti", { jti: 7 }, "jti"],
    ["stale iat", { iatOffset: -61 }, "window"],
    ["future iat", { iatOffset: 6 }, "window"],
    ["string iat", { iat: "now" }, "iat is invalid"],
  ])("refuses a proof with %s", async (_label, fields, reason) => {
    const key = await generateProofKey();
    const { iatOffset, ...claims } = fields as Record<string, unknown>;
    if (typeof iatOffset === "number") {
      claims.iat = Date.now() / 1000 + iatOffset;
    }
    const { error, message } = await refusal(
      verifyDpopProof(await proofFor(key, claims), target, options()),
    );
    expect(error).toBeInstanceOf(InvalidDpopProofError);
    expect(message).toContain(reason);
  });

  it("honours a configured iat window", async () => {
    const key = await generateProofKey();
    const iat = Math.floor(Date.now() / 1000) - 100;
    const headers = await proofFor(key, { iat });
    await expect(
      verifyDpopProof(headers, target, options({ maxAgeSeconds: 120 })),
    ).resolves.toBeDefined();
    const future = await proofFor(key, {
      iat: Math.floor(Date.now() / 1000) + 20,
    });
    await expect(
      verifyDpopProof(future, target, options({ maxFutureSeconds: 30 })),
    ).resolves.toBeDefined();
  });

  it.each([
    ["typ", { typ: "JWT" }, "typ"],
    ["alg", { alg: "RS256" }, "alg"],
    ["missing jwk", { jwk: undefined }, "jwk is missing"],
    ["array jwk", { jwk: [] }, "jwk is missing"],
    ["RSA jwk", { jwk: { kty: "RSA", n: "AQAB", e: "AQAB" } }, "P-256 EC key"],
    [
      "P-384 jwk",
      { jwk: { kty: "EC", crv: "P-384", x: "AA", y: "AA" } },
      "P-256 EC key",
    ],
  ])("refuses a proof header with a bad %s", async (_label, header, reason) => {
    const key = await generateProofKey();
    const { message } = await refusal(
      verifyDpopProof(await proofFor(key, {}, header), target, options()),
    );
    expect(message).toContain(reason);
  });

  it("refuses a jwk that carries a private member", async () => {
    const key = await generateProofKey();
    const headers = await proofFor(
      key,
      {},
      { jwk: { ...key.publicJwk, d: "secret" } },
    );
    const { message } = await refusal(
      verifyDpopProof(headers, target, options()),
    );
    expect(message).toContain("public key");
  });

  it("refuses a proof signed by another key than its jwk", async () => {
    const key = await generateProofKey();
    const other = await generateProofKey();
    const headers = await proofFor(other, {}, { jwk: key.publicJwk });
    const { message } = await refusal(
      verifyDpopProof(headers, target, options()),
    );
    expect(message).toContain("signature is invalid");
  });

  it("refuses a jwk that cannot be imported", async () => {
    const key = await generateProofKey();
    const headers = await proofFor(
      key,
      {},
      { jwk: { kty: "EC", crv: "P-256", x: "AA", y: "AA" } },
    );
    const { message } = await refusal(
      verifyDpopProof(headers, target, options()),
    );
    expect(message).toContain("signature is invalid");
  });

  it("refuses a signed proof whose signature is spelled non-canonically", async () => {
    const key = await generateProofKey();
    const proof = (await proofFor(key)).get("dpop")!;
    const alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = alphabet.indexOf(proof.at(-1)!);
    const respelled = proof.slice(0, -1) + alphabet[last | 1];
    expect(respelled).not.toStrictEqual(proof);
    const { message } = await refusal(
      verifyDpopProof(headersWith(respelled), target, options()),
    );
    expect(message).toContain("single compact JWS");
  });

  it.each([
    ["two proofs", "a.b.c, d.e.f"],
    ["a non-JWS value", "not-a-jws"],
    ["a proof over 8 KiB", `${"a".repeat(8 * 1024)}.b.c`],
  ])("refuses %s", async (_label, value) => {
    const { message } = await refusal(
      verifyDpopProof(headersWith(value), target, options()),
    );
    expect(message).toContain("single compact JWS");
  });

  it.each([
    ["non-JSON", "bm90IGpzb24"],
    ["a JSON array", base64urlEncode(new TextEncoder().encode("[]"))],
  ])("refuses a %s header segment", async (_label, segment) => {
    const { message } = await refusal(
      verifyDpopProof(headersWith(`${segment}.e30.c2ln`), target, options()),
    );
    expect(message).toContain("not a JSON JWS");
  });

  it("spends a proof once", async () => {
    const key = await generateProofKey();
    const headers = await proofFor(key);
    const dpop = options();
    await verifyDpopProof(headers, target, dpop);
    const { message } = await refusal(verifyDpopProof(headers, target, dpop));
    expect(message).toContain("already used");
  });

  it("spends the key and jti until the window closes", async () => {
    const key = await generateProofKey();
    const iat = Math.floor(Date.now() / 1000);
    const spend = vi.fn(async () => true);
    await verifyDpopProof(
      await proofFor(key, { jti: "proof-1", iat }),
      target,
      { replayStore: { spend } },
    );
    expect(spend).toHaveBeenCalledWith(
      `${key.jkt}:proof-1`,
      new Date((iat + 120) * 1000),
    );
  });

  it("refuses a replay at the last instant of the window", async () => {
    vi.useFakeTimers();
    try {
      const key = await generateProofKey();
      const iat = Math.floor(Date.now() / 1000);
      const headers = await proofFor(key, { iat });
      const dpop = options();
      await verifyDpopProof(headers, target, dpop);
      vi.setSystemTime((iat + 60) * 1000);

      const { message } = await refusal(verifyDpopProof(headers, target, dpop));

      expect(message).toContain("already used");
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not spend a proof that fails another check", async () => {
    const key = await generateProofKey();
    const spend = vi.fn(async () => true);
    await refusal(
      verifyDpopProof(await proofFor(key, { htm: "GET" }), target, {
        replayStore: { spend },
      }),
    );
    expect(spend).not.toHaveBeenCalled();
  });

  describe("ath", () => {
    it("requires the hash of the presented access token", async () => {
      const key = await generateProofKey();
      const withAth = { ...target, accessToken: "token-1" };
      const valid = await proofFor(key, {
        ath: await accessTokenHash("token-1"),
      });
      expect((await verifyDpopProof(valid, withAth, options()))?.jkt).toBe(
        key.jkt,
      );

      for (const claims of [{}, { ath: await accessTokenHash("token-2") }]) {
        const { message } = await refusal(
          verifyDpopProof(await proofFor(key, claims), withAth, options()),
        );
        expect(message).toContain("ath");
      }
    });
  });

  describe("nonces", () => {
    const nonce = {
      issue: vi.fn(() => "nonce-2"),
      check: (value: string) => value === "nonce-1",
    };

    it("asks for the server nonce when a proof lacks a current one", async () => {
      const key = await generateProofKey();
      for (const claims of [{}, { nonce: "stale" }, { nonce: 5 }]) {
        const { error } = await refusal(
          verifyDpopProof(
            await proofFor(key, claims),
            { ...target, nonceRequired: true },
            options({ nonce }),
          ),
        );
        expect(error).toBeInstanceOf(UseDpopNonceError);
        expect(
          (error as Error & { headers: Headers }).headers.get("DPoP-Nonce"),
        ).toBe("nonce-2");
      }
    });

    it("accepts a proof with a current nonce", async () => {
      const key = await generateProofKey();
      const headers = await proofFor(key, { nonce: "nonce-1" });
      await expect(
        verifyDpopProof(
          headers,
          { ...target, nonceRequired: true },
          options({ nonce }),
        ),
      ).resolves.toBeDefined();
    });

    it("ignores nonces when the target does not require one", async () => {
      const key = await generateProofKey();
      await expect(
        verifyDpopProof(await proofFor(key), target, options({ nonce })),
      ).resolves.toBeDefined();
    });
  });
});

describe("MemoryDpopReplayStore", () => {
  it("spends a key once until it expires", async () => {
    vi.useFakeTimers();
    try {
      const store = new MemoryDpopReplayStore();
      const expiresAt = new Date(Date.now() + 1_000);
      expect(await store.spend("key", expiresAt)).toBe(true);
      expect(await store.spend("key", expiresAt)).toBe(false);
      expect(await store.spend("other", expiresAt)).toBe(true);
      vi.advanceTimersByTime(1_000);
      expect(await store.spend("key", new Date(Date.now() + 1_000))).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
