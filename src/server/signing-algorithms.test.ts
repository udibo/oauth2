import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../utils/_encoding.ts";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  importSigningKeyJwk,
  RotatingSigningKeyProvider,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
  signJwt,
  StaticSigningKeyProvider,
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

const awaitedKeys = {
  firstEs256: await generateSigningKey(),
  secondEs256: await generateSigningKey(),
};

type AkpJwk = JsonWebKey & { kid?: string; pub?: string; priv?: string };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function headerOf(jwt: string): Record<string, unknown> {
  return JSON.parse(decoder.decode(decodeBase64Url(jwt.split(".")[0])));
}

function segment(value: unknown): string {
  return encodeBase64Url(encoder.encode(JSON.stringify(value)));
}

describe("SIGNING_ALGORITHMS", () => {
  it("lists ES256 and the three RFC 9964 ML-DSA parameter sets", () => {
    expect([...SIGNING_ALGORITHMS]).toStrictEqual([
      "ES256",
      "ML-DSA-44",
      "ML-DSA-65",
      "ML-DSA-87",
    ]);
  });
});

describe("generateSigningKey", () => {
  it("still makes an ES256 key when no algorithm is named", async () => {
    const key = await generateSigningKey();
    expect(key.alg).toBe("ES256");
    expect(key.publicJwk.alg).toBe("ES256");
    expect(key.publicJwk.kty).toBe("EC");
  });

  it("refuses an algorithm it cannot sign with", async () => {
    await expect(
      generateSigningKey("HS256" as SigningAlgorithm),
    ).rejects.toThrow(new TypeError("Unsupported signing algorithm: HS256"));
  });

  it.skipIf(mlDsaSupported)(
    "says ML-DSA needs a newer runtime when Web Crypto lacks it",
    async () => {
      await expect(generateSigningKey("ML-DSA-65")).rejects.toThrow(
        "ML-DSA-65 signing needs a runtime whose Web Crypto supports it, such as Node.js 24.7 or later",
      );
    },
  );
});

describe("ML-DSA runtime requirement", () => {
  it("names the runtime requirement when Web Crypto does not recognise ML-DSA", async () => {
    using _ = vi
      .spyOn(crypto.subtle, "generateKey")
      .mockRejectedValue(
        new DOMException("Unrecognized algorithm name", "NotSupportedError"),
      );

    await expect(generateSigningKey("ML-DSA-44")).rejects.toThrow(
      "ML-DSA-44 signing needs a runtime whose Web Crypto supports it, such as Node.js 24.7 or later",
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
    ).rejects.toThrow(
      "ML-DSA-87 signing needs a runtime whose Web Crypto supports it, such as Node.js 24.7 or later",
    );
  });

  it("passes any other key generation failure through unchanged", async () => {
    const failure = new DOMException("no entropy", "OperationError");
    using _ = vi.spyOn(crypto.subtle, "generateKey").mockRejectedValue(failure);

    await expect(generateSigningKey("ML-DSA-65")).rejects.toBe(failure);
  });

  it("does not blame the runtime for an ES256 key Web Crypto refuses", async () => {
    const failure = new DOMException("refused", "NotSupportedError");
    using _ = vi.spyOn(crypto.subtle, "generateKey").mockRejectedValue(failure);

    await expect(generateSigningKey("ES256")).rejects.toBe(failure);
  });
});

describe.runIf(mlDsaSupported)("ML-DSA signing keys", () => {
  for (const alg of ML_DSA) {
    it(`signs and verifies a ${alg} JWT`, async () => {
      const key = await generateSigningKey(alg);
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
      expect(headerOf(jwt)).toStrictEqual({
        alg,
        typ: "JWT",
        kid: key.kid,
      });
      expect(decodeBase64Url(jwt.split(".")[2]).byteLength).toBe(
        SIGNATURE_BYTES[alg],
      );
      expect((await verifyJwt(jwt, key.publicJwk))?.sub).toBe("user-1");
    });
  }

  it("round-trips an ML-DSA key through export and import in seed form", async () => {
    const key = await generateSigningKey("ML-DSA-65");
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
      await generateSigningKey("ML-DSA-44"),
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
    const mlDsa = await generateSigningKey("ML-DSA-44");

    expect(
      await verifyJwt(await signJwt(es256, { sub: "x" }), mlDsa.publicJwk),
    ).toBe(undefined);
    expect(
      await verifyJwt(await signJwt(mlDsa, { sub: "x" }), es256.publicJwk),
    ).toBe(undefined);
  });

  it("refuses a token whose header names a different ML-DSA level than the key", async () => {
    const key = await generateSigningKey("ML-DSA-44");
    const signingInput = `${segment({ alg: "ML-DSA-65", typ: "JWT", kid: key.kid })}.${segment({ sub: "x" })}`;
    const signature = await crypto.subtle.sign(
      { name: "ML-DSA-44" },
      key.privateKey,
      encoder.encode(signingInput),
    );
    const relabelled = `${signingInput}.${encodeBase64Url(new Uint8Array(signature))}`;

    expect(await verifyJwt(relabelled, key.publicJwk)).toBe(undefined);
  });

  it("refuses to import an AKP JWK whose alg is not an ML-DSA level it knows", async () => {
    const jwk = await exportSigningKeyJwk(
      await generateSigningKey("ML-DSA-44"),
    );
    await expect(
      importSigningKeyJwk({ ...jwk, alg: "ML-DSA-99" }),
    ).rejects.toThrow(
      new TypeError(
        'Cannot import a signing key with kty "AKP" and alg "ML-DSA-99"',
      ),
    );
  });
});

describe("verifyJwt algorithm binding", () => {
  it("refuses an ES256-signed token whose header names another algorithm", async () => {
    const key = await generateSigningKey();
    const signingInput = `${segment({ alg: "ES384", typ: "JWT", kid: key.kid })}.${segment({ sub: "x" })}`;
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key.privateKey,
      encoder.encode(signingInput),
    );
    const jwt = `${signingInput}.${encodeBase64Url(new Uint8Array(signature))}`;

    expect(await verifyJwt(jwt, key.publicJwk)).toBe(undefined);
  });

  it("verifies against an EC P-256 JWK that omits alg", async () => {
    const key = await generateSigningKey();
    const { alg: _alg, ...jwk } = key.publicJwk;
    const jwt = await signJwt(key, { sub: "x" });

    expect((await verifyJwt(jwt, jwk))?.sub).toBe("x");
  });

  it.each([
    [
      "an EC P-384 key without alg",
      { kty: "EC", crv: "P-384", x: "x", y: "y" },
    ],
    ["an AKP key without alg", { kty: "AKP", pub: "x" }],
    ["an ES256 alg on an AKP key", { kty: "AKP", alg: "ES256", pub: "x" }],
    [
      "an ES256 alg on a P-384 key",
      { kty: "EC", crv: "P-384", alg: "ES256", x: "x", y: "y" },
    ],
    [
      "an algorithm it does not sign with",
      { kty: "RSA", alg: "RS256", n: "x", e: "AQAB" },
    ],
  ])("verifies nothing against %s", async (_name, jwk) => {
    const key = await generateSigningKey();
    const jwt = await signJwt(key, { sub: "x" });

    expect(await verifyJwt(jwt, jwk as JsonWebKey)).toBe(undefined);
    await expect(importSigningKeyJwk(jwk as JsonWebKey)).rejects.toThrow(
      TypeError,
    );
  });

  it("never lets a caller's header override the key's algorithm", async () => {
    const key = await generateSigningKey();
    const jwt = await signJwt(key, { sub: "x" }, { alg: "none" });

    expect(headerOf(jwt).alg).toBe("ES256");
    expect((await verifyJwt(jwt, key.publicJwk))?.sub).toBe("x");
  });
});

describe.runIf(mlDsaSupported)(
  "RotatingSigningKeyProvider with several algorithms",
  () => {
    it("signs with the key of the algorithm asked for, and the first current key by default", async () => {
      const es256 = await generateSigningKey();
      const mlDsa = await generateSigningKey("ML-DSA-65");
      const provider = new RotatingSigningKeyProvider({
        current: [es256, mlDsa],
      });

      expect((await provider.getSigningKey()).kid).toBe(es256.kid);
      expect((await provider.getSigningKey("ES256")).kid).toBe(es256.kid);
      expect((await provider.getSigningKey("ML-DSA-65")).kid).toBe(mlDsa.kid);
      expect(provider.algorithms).toStrictEqual(["ES256", "ML-DSA-65"]);
    });

    it("makes another algorithm the default with one setting", async () => {
      const es256 = await generateSigningKey();
      const mlDsa = await generateSigningKey("ML-DSA-44");
      const provider = new RotatingSigningKeyProvider({
        current: [es256, mlDsa],
        defaultAlgorithm: "ML-DSA-44",
      });

      expect((await provider.getSigningKey()).kid).toBe(mlDsa.kid);
      expect(provider.algorithms).toStrictEqual(["ML-DSA-44", "ES256"]);
    });

    it("refuses an algorithm it holds no current key for", async () => {
      const provider = new RotatingSigningKeyProvider({
        current: [await generateSigningKey()],
        previous: [await generateSigningKey("ML-DSA-87")],
      });

      await expect(provider.getSigningKey("ML-DSA-87")).rejects.toThrow(
        new TypeError("No current signing key for ML-DSA-87"),
      );
      expect(provider.algorithms).toStrictEqual(["ES256"]);
    });

    it("publishes every current key first, then the previous keys", async () => {
      const es256 = await generateSigningKey();
      const mlDsa = await generateSigningKey("ML-DSA-65");
      const oldEs256 = await generateSigningKey();
      const provider = new RotatingSigningKeyProvider({
        current: [es256, mlDsa],
        previous: [oldEs256],
      });

      const { keys } = await provider.getPublicJwks();
      expect(keys.map((jwk) => (jwk as { kid?: string }).kid)).toStrictEqual([
        es256.kid,
        mlDsa.kid,
        oldEs256.kid,
      ]);
      for (const jwk of keys) {
        expect((jwk as Record<string, unknown>).d).toBe(undefined);
        expect((jwk as Record<string, unknown>).priv).toBe(undefined);
      }
    });
  },
);

describe("provider algorithm checks", () => {
  it("names its key's algorithm and refuses any other", async () => {
    const provider = new StaticSigningKeyProvider(awaitedKeys.firstEs256);

    expect(provider.algorithms).toStrictEqual(["ES256"]);
    expect((await provider.getSigningKey("ES256")).kid).toBe(
      awaitedKeys.firstEs256.kid,
    );
    await expect(provider.getSigningKey("ML-DSA-44")).rejects.toThrow(
      new TypeError("No current signing key for ML-DSA-44"),
    );
  });

  it("refuses two current keys for one algorithm", async () => {
    expect(
      () =>
        new RotatingSigningKeyProvider({
          current: [awaitedKeys.firstEs256, awaitedKeys.secondEs256],
        }),
    ).toThrow(new TypeError("More than one current signing key for ES256"));
  });

  it("refuses an empty list of current keys", () => {
    expect(() => new RotatingSigningKeyProvider({ current: [] })).toThrow(
      new TypeError("RotatingSigningKeyProvider needs a current key"),
    );
  });

  it("refuses a default algorithm with no current key", () => {
    expect(
      () =>
        new RotatingSigningKeyProvider({
          current: [awaitedKeys.firstEs256],
          defaultAlgorithm: "ML-DSA-65",
        }),
    ).toThrow(new TypeError("No current signing key for ML-DSA-65"));
  });
});
