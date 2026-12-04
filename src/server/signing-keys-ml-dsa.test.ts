import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../utils/_encoding.ts";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  importSigningKeyJwk,
  RotatingSigningKeyProvider,
  SIGNING_ALGORITHMS,
  StaticSigningKeyProvider,
  signJwt,
  verifyJwt,
} from "./signing-keys.ts";

const ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const SIGNATURE_BYTES: Record<(typeof ML_DSA)[number], number> = {
  "ML-DSA-44": 2420,
  "ML-DSA-65": 3309,
  "ML-DSA-87": 4627,
};

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

type AkpJwk = JsonWebKey & { kid?: string; pub?: string; priv?: string };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function headerOf(jwt: string): Record<string, unknown> {
  return JSON.parse(decoder.decode(decodeBase64Url(jwt.split(".")[0])));
}

function segment(value: unknown): string {
  return encodeBase64Url(encoder.encode(JSON.stringify(value)));
}

const RUNTIME_MESSAGE = (alg: string): string =>
  `${alg} signing needs a runtime whose Web Crypto supports it, such as Node.js 24.7 or later`;

describe("SIGNING_ALGORITHMS", () => {
  it("adds the three RFC 9964 ML-DSA parameter sets after ES256 and RS256", () => {
    expect([...SIGNING_ALGORITHMS]).toStrictEqual([
      "ES256",
      "RS256",
      "ML-DSA-44",
      "ML-DSA-65",
      "ML-DSA-87",
    ]);
  });
});

describe("ML-DSA runtime requirement", () => {
  it.skipIf(mlDsaSupported)(
    "says ML-DSA needs a newer runtime when Web Crypto lacks it",
    async () => {
      await expect(generateSigningKey({ alg: "ML-DSA-65" })).rejects.toThrow(
        RUNTIME_MESSAGE("ML-DSA-65"),
      );
    },
  );

  it("names the runtime requirement when Web Crypto does not recognise ML-DSA", async () => {
    using _ = vi
      .spyOn(crypto.subtle, "generateKey")
      .mockRejectedValue(
        new DOMException("Unrecognized algorithm name", "NotSupportedError"),
      );

    await expect(generateSigningKey({ alg: "ML-DSA-44" })).rejects.toThrow(
      RUNTIME_MESSAGE("ML-DSA-44"),
    );
  });

  it("names the runtime requirement when importing an ML-DSA key", async () => {
    using _ = vi
      .spyOn(crypto.subtle, "importKey")
      .mockRejectedValue(
        new DOMException("Unrecognized algorithm name", "NotSupportedError"),
      );

    await expect(
      importSigningKeyJwk({
        kty: "AKP",
        alg: "ML-DSA-87",
        pub: "x",
        priv: "y",
      } as JsonWebKey),
    ).rejects.toThrow(RUNTIME_MESSAGE("ML-DSA-87"));
  });

  it("passes any other key generation failure through unchanged", async () => {
    const failure = new DOMException("no entropy", "OperationError");
    using _ = vi.spyOn(crypto.subtle, "generateKey").mockRejectedValue(failure);

    await expect(generateSigningKey({ alg: "ML-DSA-65" })).rejects.toBe(
      failure,
    );
  });

  it("does not blame the runtime for an ES256 key Web Crypto refuses", async () => {
    const failure = new DOMException("refused", "NotSupportedError");
    using _ = vi.spyOn(crypto.subtle, "generateKey").mockRejectedValue(failure);

    await expect(generateSigningKey()).rejects.toBe(failure);
  });
});

describe.runIf(mlDsaSupported)("ML-DSA signing keys", () => {
  for (const alg of ML_DSA) {
    it(`signs and verifies a ${alg} JWT`, async () => {
      const key = await generateSigningKey({ alg });
      expect(key.alg).toBe(alg);
      expect(Object.keys(key.publicJwk).sort()).toStrictEqual([
        "alg",
        "kid",
        "kty",
        "pub",
        "use",
      ]);
      expect(key.publicJwk).toMatchObject({ kty: "AKP", alg, use: "sig" });

      const jwt = await signJwt(key, { sub: "user-1" });
      expect(headerOf(jwt)).toStrictEqual({ alg, typ: "JWT", kid: key.kid });
      expect(decodeBase64Url(jwt.split(".")[2]).byteLength).toBe(
        SIGNATURE_BYTES[alg],
      );
      expect((await verifyJwt(jwt, key.publicJwk))?.sub).toBe("user-1");
    });
  }

  it("round-trips an ML-DSA key through export and import in seed form", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-65" });
    const exported: AkpJwk = await exportSigningKeyJwk(key);
    expect(exported.kty).toBe("AKP");
    expect(exported.alg).toBe("ML-DSA-65");
    expect(decodeBase64Url(exported.priv ?? "").byteLength).toBe(32);

    const imported = await importSigningKeyJwk(exported);
    expect(imported.alg).toBe("ML-DSA-65");
    expect(imported.kid).toBe(key.kid);
    expect(imported.publicJwk).toStrictEqual(key.publicJwk);
    const jwt = await signJwt(imported, { sub: "user-2" });
    expect((await verifyJwt(jwt, key.publicJwk))?.sub).toBe("user-2");
  });

  it("gives a kid-less AKP JWK the thumbprint of its alg, kty and pub", async () => {
    const { kid: _kid, ...jwk }: AkpJwk = await exportSigningKeyJwk(
      await generateSigningKey({ alg: "ML-DSA-44" }),
    );
    const expected = createHash("sha256")
      .update(`{"alg":"ML-DSA-44","kty":"AKP","pub":"${jwk.pub}"}`)
      .digest("base64url");

    const imported = await importSigningKeyJwk(jwk);

    expect(imported.kid).toBe(expected);
    expect(imported.publicJwk.kid).toBe(expected);
  });

  it("refuses a token signed by a key of another algorithm", async () => {
    const es256 = await generateSigningKey();
    const mlDsa = await generateSigningKey({ alg: "ML-DSA-44" });

    expect(
      await verifyJwt(await signJwt(es256, { sub: "x" }), mlDsa.publicJwk),
    ).toBe(undefined);
    expect(
      await verifyJwt(await signJwt(mlDsa, { sub: "x" }), es256.publicJwk),
    ).toBe(undefined);
  });

  it("refuses a token whose header names a different ML-DSA level than the key", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const signingInput = `${segment({ alg: "ML-DSA-65", typ: "JWT", kid: key.kid })}.${segment({ sub: "x" })}`;
    const signature = await crypto.subtle.sign(
      { name: "ML-DSA-44" },
      key.privateKey,
      encoder.encode(signingInput),
    );
    const relabelled = `${signingInput}.${encodeBase64Url(new Uint8Array(signature))}`;

    expect(await verifyJwt(relabelled, key.publicJwk)).toBe(undefined);
  });

  it("refuses an AKP JWK without an alg or with an unknown one", async () => {
    const jwk = await exportSigningKeyJwk(
      await generateSigningKey({ alg: "ML-DSA-44" }),
    );
    const { alg: _alg, ...withoutAlg } = jwk;

    await expect(
      importSigningKeyJwk({ ...jwk, alg: "ML-DSA-99" }),
    ).rejects.toThrow("unsupported signing key algorithm: ML-DSA-99");
    await expect(importSigningKeyJwk(withoutAlg)).rejects.toThrow(
      "a ES256 signing key must be a EC JWK",
    );
  });

  it("offers ML-DSA next to ES256 from one provider", async () => {
    const es256 = await generateSigningKey();
    const mlDsa = await generateSigningKey({ alg: "ML-DSA-65" });
    const provider = new RotatingSigningKeyProvider({
      current: [es256, mlDsa],
    });

    expect(provider.signingAlgorithms).toStrictEqual(["ES256", "ML-DSA-65"]);
    expect((await provider.getSigningKey()).kid).toBe(es256.kid);
    expect((await provider.getSigningKey("ML-DSA-65")).kid).toBe(mlDsa.kid);
    const { keys } = await provider.getPublicJwks();
    expect(keys).toStrictEqual([es256.publicJwk, mlDsa.publicJwk]);
    for (const published of keys) {
      expect((published as Record<string, unknown>).priv).toBe(undefined);
      expect((published as Record<string, unknown>).d).toBe(undefined);
    }
  });
});

describe.runIf(mlDsaSupported)("ML-DSA interoperability", () => {
  const vector: {
    privateJwk: AkpJwk;
    kid: string;
    jws: string;
  } = JSON.parse(
    readFileSync(
      new URL("./_test_ml-dsa-44.jose.json", import.meta.url),
      "utf8",
    ),
  );

  it("derives the published example's thumbprint kid from its JWK", async () => {
    const key = await importSigningKeyJwk(vector.privateJwk);

    expect(key.kid).toBe(vector.kid);
    expect((key.publicJwk as AkpJwk).pub).toBe(vector.privateJwk.pub);
  });

  it("publishes a public JWK that verifies the published example JWS", async () => {
    const key = await importSigningKeyJwk(vector.privateJwk);
    const [header, payload, signature] = vector.jws.split(".");
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      key.publicJwk,
      { name: "ML-DSA-44" },
      false,
      ["verify"],
    );

    expect(
      await crypto.subtle.verify(
        { name: "ML-DSA-44" },
        publicKey,
        new Uint8Array(decodeBase64Url(signature)),
        encoder.encode(`${header}.${payload}`),
      ),
    ).toBe(true);
  });
});

describe("current keys sharing a kid", () => {
  it("are refused, since JWKS would publish only one of them", async () => {
    const es256 = await generateSigningKey();
    const rs256 = await generateSigningKey({ alg: "RS256" });
    const clash = { ...rs256, kid: es256.kid };

    expect(
      () => new RotatingSigningKeyProvider({ current: [es256, clash] }),
    ).toThrow(
      `two current signing keys share the kid ${es256.kid}: give each key its own kid`,
    );
    expect(() => new StaticSigningKeyProvider([es256, clash])).toThrow(
      `two current signing keys share the kid ${es256.kid}: give each key its own kid`,
    );
  });
});

describe("importing a key whose public half does not match", () => {
  it("refuses an RS256 JWK whose public exponent was changed", async () => {
    const jwk = await exportSigningKeyJwk(
      await generateSigningKey({ alg: "RS256" }),
    );

    await expect(importSigningKeyJwk({ ...jwk, e: "AQAD" })).rejects.toThrow(
      "the RS256 signing key's public half does not verify its own signature",
    );
  });

  it("refuses an RS256 JWK whose modulus belongs to another key, whether Web Crypto or the self-check catches it", async () => {
    const jwk = await exportSigningKeyJwk(
      await generateSigningKey({ alg: "RS256" }),
    );
    const other = await exportSigningKeyJwk(
      await generateSigningKey({ alg: "RS256" }),
    );

    await expect(importSigningKeyJwk({ ...jwk, n: other.n })).rejects.toThrow(
      /^(the RS256 signing key's public half does not verify its own signature|Invalid keyData)$/,
    );
  });

  it.runIf(mlDsaSupported)(
    "leaves an AKP JWK whose pub belongs to another key to Web Crypto, which rejects it at import",
    async () => {
      const jwk: AkpJwk = await exportSigningKeyJwk(
        await generateSigningKey({ alg: "ML-DSA-44" }),
      );
      const other: AkpJwk = await exportSigningKeyJwk(
        await generateSigningKey({ alg: "ML-DSA-44" }),
      );

      await expect(
        importSigningKeyJwk({ ...jwk, pub: other.pub } as JsonWebKey),
      ).rejects.toMatchObject({ name: "DataError" });
    },
  );
});
