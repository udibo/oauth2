import { Secret } from "../models/secret.ts";
import { createHash } from "node:crypto";
import { assert, describe, expect, it } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../utils/_encoding.ts";
import { Scope } from "../models/scope.ts";
import type { User } from "../models/user.ts";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  jwtTokenGenerator,
  type JwtTokenGeneratorOptions,
  importSigningKeyJwk,
  RotatingSigningKeyProvider,
  type SigningKey,
  type SigningKeyProvider,
  signingAlgorithmsOf,
  signJwt,
  StaticSigningKeyProvider,
  verifyJwt,
} from "./signing-keys.ts";

function kidHeaderOf(jwt: string): string {
  return JSON.parse(
    new TextDecoder().decode(decodeBase64Url(jwt.split(".")[0])),
  ).kid;
}

function jwkByKid(
  jwks: { keys: JsonWebKey[] },
  kid: string,
): JsonWebKey | undefined {
  return jwks.keys.find((jwk) => (jwk as { kid?: string }).kid === kid);
}

describe("signing keys", () => {
  it("signs a JWT that verifies against the published public JWK", async () => {
    const key = await generateSigningKey();
    const jwt = await signJwt(key, { sub: "user-1", iss: "https://issuer" });

    const payload = await verifyJwt(jwt, key.publicJwk);
    expect(payload?.sub).toStrictEqual("user-1");
    expect(payload?.iss).toStrictEqual("https://issuer");

    const header = JSON.parse(
      new TextDecoder().decode(decodeBase64Url(jwt.split(".")[0])),
    );
    expect(header.alg).toStrictEqual("ES256");
    expect(header.kid).toStrictEqual(key.kid);
  });

  it("rejects a tampered token and a wrong key", async () => {
    const key = await generateSigningKey();
    const other = await generateSigningKey();
    const jwt = await signJwt(key, { sub: "user-1" });

    expect(await verifyJwt(jwt, other.publicJwk)).toStrictEqual(undefined);
    const [h, p, s] = jwt.split(".");
    const tamperedPayload = p.slice(0, -2) + (p.endsWith("aa") ? "bb" : "aa");
    expect(
      await verifyJwt(`${h}.${tamperedPayload}.${s}`, key.publicJwk),
    ).toStrictEqual(undefined);
    expect(await verifyJwt("garbage", key.publicJwk)).toStrictEqual(undefined);
    const notJson = encodeBase64Url(new TextEncoder().encode("not json"));
    expect(
      await verifyJwt(`${notJson}.${p}.${s}`, key.publicJwk),
    ).toStrictEqual(undefined);
  });

  it("round-trips non-ASCII claim values", async () => {
    const key = await generateSigningKey();
    const jwt = await signJwt(key, { name: "José García" });
    const payload = await verifyJwt(jwt, key.publicJwk);
    expect(payload?.name).toStrictEqual("José García");
  });

  it("rejects a token whose exp is in the past", async () => {
    const key = await generateSigningKey();
    const jwt = await signJwt(key, {
      sub: "user-1",
      exp: Math.floor(Date.now() / 1000) - 60,
    });
    expect(await verifyJwt(jwt, key.publicJwk)).toStrictEqual(undefined);
  });

  it("round-trips a key through export/import", async () => {
    const key = await generateSigningKey();
    const exported = await exportSigningKeyJwk(key);
    assert.exists(exported.d, "exported key must include private material");

    const imported = await importSigningKeyJwk(exported);
    expect(imported.kid).toStrictEqual(key.kid);
    const jwt = await signJwt(imported, { sub: "user-2" });
    expect((await verifyJwt(jwt, key.publicJwk))?.sub).toStrictEqual("user-2");
  });

  it("gives a kid-less JWK its RFC 7638 thumbprint as the kid, the same on every import", async () => {
    const { kid: _kid, ...jwk } = await exportSigningKeyJwk(
      await generateSigningKey(),
    );
    const expected = createHash("sha256")
      .update(`{"crv":"${jwk.crv}","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`)
      .digest("base64url");

    const first = await importSigningKeyJwk(jwk);
    const second = await importSigningKeyJwk(structuredClone(jwk));

    expect(first.kid).toBe(expected);
    expect(second.kid).toBe(expected);
    expect(first.publicJwk.kid).toBe(expected);
    const jwt = await signJwt(first, { sub: "user-3" });
    expect(kidHeaderOf(jwt)).toBe(expected);
  });

  it("keeps the kid a JWK already sets", async () => {
    const jwk = await exportSigningKeyJwk(await generateSigningKey());

    const imported = await importSigningKeyJwk({ ...jwk, kid: "2026-10-key" });

    expect(imported.kid).toBe("2026-10-key");
    expect(imported.publicJwk.kid).toBe("2026-10-key");
  });

  it("publishes only public material in the JWKS", async () => {
    const key = await generateSigningKey();
    const provider = new StaticSigningKeyProvider([key]);
    const jwks = await provider.getPublicJwks();
    expect(jwks.keys.length).toStrictEqual(1);
    const jwk = jwks.keys[0] as Record<string, unknown>;
    expect(jwk.d).toStrictEqual(undefined);
    expect(jwk.kid).toStrictEqual(key.kid);
    assert(jwk.x && jwk.y);
  });
});

function headerOf(jwt: string): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(decodeBase64Url(jwt.split(".")[0])),
  );
}

describe("RS256 signing keys", () => {
  it("signs an RS256 JWT that verifies against its published RSA JWK", async () => {
    const key = await generateSigningKey({ alg: "RS256" });
    const jwt = await signJwt(key, { sub: "user-1" });

    expect(key.alg).toStrictEqual("RS256");
    expect(headerOf(jwt)).toStrictEqual({
      alg: "RS256",
      typ: "JWT",
      kid: key.kid,
    });
    expect((await verifyJwt(jwt, key.publicJwk))?.sub).toStrictEqual("user-1");
  });

  it("publishes a 2048-bit RSA public JWK with no private material", async () => {
    const key = await generateSigningKey({ alg: "RS256" });

    expect(Object.keys(key.publicJwk).sort()).toStrictEqual([
      "alg",
      "e",
      "kid",
      "kty",
      "n",
      "use",
    ]);
    expect(key.publicJwk).toMatchObject({
      kty: "RSA",
      e: "AQAB",
      alg: "RS256",
      use: "sig",
    });
    expect(decodeBase64Url(key.publicJwk.n!).length).toStrictEqual(256);
  });

  it("refuses an algorithm it cannot sign with", async () => {
    await expect(
      generateSigningKey({ alg: "PS256" as "RS256" }),
    ).rejects.toThrow("unsupported signing key algorithm: PS256");
  });

  it("round-trips an RS256 key through export/import", async () => {
    const key = await generateSigningKey({ alg: "RS256" });
    const exported = await exportSigningKeyJwk(key);
    const imported = await importSigningKeyJwk(exported);
    const jwt = await signJwt(imported, { sub: "user-1" });

    expect(exported.alg).toStrictEqual("RS256");
    expect(imported.alg).toStrictEqual("RS256");
    expect(imported.publicJwk).toStrictEqual(key.publicJwk);
    expect((await verifyJwt(jwt, key.publicJwk))?.sub).toStrictEqual("user-1");
  });

  it("reads an RSA JWK with no alg as RS256 and gives it its thumbprint kid", async () => {
    const key = await generateSigningKey({ alg: "RS256" });
    const { alg: _alg, kid: _kid, ...jwk } = await exportSigningKeyJwk(key);
    const imported = await importSigningKeyJwk(jwk);

    expect(imported.alg).toStrictEqual("RS256");
    expect(imported.kid).toStrictEqual(
      createHash("sha256")
        .update(JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n }))
        .digest("base64url"),
    );
  });

  it("refuses a JWK whose alg does not match its key type", async () => {
    const ec = await exportSigningKeyJwk(await generateSigningKey());
    const rsa = await exportSigningKeyJwk(
      await generateSigningKey({ alg: "RS256" }),
    );

    await expect(importSigningKeyJwk({ ...ec, alg: "RS256" })).rejects.toThrow(
      "a RS256 signing key must be a RSA JWK",
    );
    await expect(importSigningKeyJwk({ ...rsa, alg: "ES256" })).rejects.toThrow(
      "a ES256 signing key must be a EC JWK",
    );
    await expect(importSigningKeyJwk({ ...rsa, alg: "RS512" })).rejects.toThrow(
      "unsupported signing key algorithm: RS512",
    );
  });

  it("refuses an RSA key shorter than 2048 bits", async () => {
    const pair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256",
        modulusLength: 1024,
        publicExponent: new Uint8Array([1, 0, 1]),
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);

    await expect(importSigningKeyJwk(jwk)).rejects.toThrow(
      "an RS256 signing key needs a modulus of at least 2048 bits",
    );
  });

  it("refuses a token whose header names another algorithm than the key's", async () => {
    const key = await generateSigningKey({ alg: "RS256" });
    const relabelled = await signJwt(key, { sub: "user-1" }, { alg: "ES256" });

    expect(headerOf(relabelled).alg).toStrictEqual("ES256");
    expect(await verifyJwt(relabelled, key.publicJwk)).toStrictEqual(undefined);
  });

  it("does not verify an ES256 token against an RSA key or the reverse", async () => {
    const ec = await generateSigningKey();
    const rsa = await generateSigningKey({ alg: "RS256" });

    expect(
      await verifyJwt(await signJwt(ec, { sub: "a" }), rsa.publicJwk),
    ).toStrictEqual(undefined);
    expect(
      await verifyJwt(await signJwt(rsa, { sub: "a" }), ec.publicJwk),
    ).toStrictEqual(undefined);
  });
});

describe("signing keys for more than one algorithm", () => {
  it("signs with the first key by default and with the key for a named algorithm", async () => {
    const ec = await generateSigningKey();
    const rsa = await generateSigningKey({ alg: "RS256" });
    const provider = new StaticSigningKeyProvider([ec, rsa]);

    expect(provider.signingAlgorithms).toStrictEqual(["ES256", "RS256"]);
    expect(await provider.getSigningKey()).toBe(ec);
    expect(await provider.getSigningKey("ES256")).toBe(ec);
    expect(await provider.getSigningKey("RS256")).toBe(rsa);
    expect(await provider.getPublicJwks()).toStrictEqual({
      keys: [ec.publicJwk, rsa.publicJwk],
    });
  });

  it("keeps a single-key provider ES256 only", async () => {
    const provider = new StaticSigningKeyProvider([await generateSigningKey()]);

    expect(provider.signingAlgorithms).toStrictEqual(["ES256"]);
    await expect(provider.getSigningKey("RS256")).rejects.toThrow(
      "no current RS256 signing key",
    );
  });

  it("refuses two current keys for one algorithm and an empty key list", async () => {
    const first = await generateSigningKey();
    const second = await generateSigningKey();

    expect(() => new StaticSigningKeyProvider([first, second])).toThrow(
      "more than one current ES256 signing key",
    );
    expect(
      () => new RotatingSigningKeyProvider({ current: [first, second] }),
    ).toThrow("more than one current ES256 signing key");
    expect(() => new StaticSigningKeyProvider([])).toThrow(
      "at least one signing key is required",
    );
  });

  it("refuses a bare key from an untyped caller instead of a key list", async () => {
    const first = await generateSigningKey();
    expect(() => new StaticSigningKeyProvider(first as never)).toThrow(
      "at least one signing key is required",
    );
    expect(
      () => new RotatingSigningKeyProvider({ current: first as never }),
    ).toThrow("at least one signing key is required");
  });

  it("rotates one algorithm while another stays current", async () => {
    const ec = await generateSigningKey();
    const oldRsa = await generateSigningKey({ alg: "RS256" });
    const newRsa = await generateSigningKey({ alg: "RS256" });
    const provider = new RotatingSigningKeyProvider({
      current: [ec, newRsa],
      previous: [oldRsa],
    });

    expect(provider.signingAlgorithms).toStrictEqual(["ES256", "RS256"]);
    expect(await provider.getSigningKey()).toBe(ec);
    expect(await provider.getSigningKey("RS256")).toBe(newRsa);
    expect(await provider.getPublicJwks()).toStrictEqual({
      keys: [ec.publicJwk, newRsa.publicJwk, oldRsa.publicJwk],
    });
  });

  it("treats a provider that lists no algorithms as ES256", async () => {
    const key = await generateSigningKey();
    const provider: SigningKeyProvider = {
      getSigningKey: () => Promise.resolve(key),
      getPublicJwks: () => Promise.resolve({ keys: [key.publicJwk] }),
    };

    expect(signingAlgorithmsOf(provider)).toStrictEqual(["ES256"]);
  });
});

describe("RotatingSigningKeyProvider", () => {
  it("signs with the current key only", async () => {
    const current = await generateSigningKey();
    const previous = await generateSigningKey();
    const provider = new RotatingSigningKeyProvider({
      current: [current],
      previous: [previous],
    });

    const signing = await provider.getSigningKey();
    expect(signing.kid).toStrictEqual(current.kid);
    const jwt = await signJwt(signing, { sub: "user-1" });
    expect(kidHeaderOf(jwt)).toStrictEqual(current.kid);
  });

  it("publishes current + previous during the grace window", async () => {
    const current = await generateSigningKey();
    const previous = await generateSigningKey();
    const provider = new RotatingSigningKeyProvider({
      current: [current],
      previous: [previous],
    });

    const jwks = await provider.getPublicJwks();
    expect(jwks.keys.length).toStrictEqual(2);
    expect(
      (jwks.keys[0] as { kid?: string }).kid,
      "current key is published first",
    ).toStrictEqual(current.kid);
    assert.exists(jwkByKid(jwks, current.kid));
    assert.exists(jwkByKid(jwks, previous.kid));
    for (const jwk of jwks.keys) {
      expect((jwk as Record<string, unknown>).d).toStrictEqual(undefined);
    }
  });

  it("keeps a token signed by the previous key verifying while it is published", async () => {
    const previous = await generateSigningKey();
    const current = await generateSigningKey();
    const oldToken = await signJwt(previous, { sub: "grace" });

    const provider = new RotatingSigningKeyProvider({
      current: [current],
      previous: [previous],
    });
    const jwks = await provider.getPublicJwks();

    const publishedForKid = jwkByKid(jwks, kidHeaderOf(oldToken));
    assert.exists(publishedForKid, "the old kid must still be published");
    expect((await verifyJwt(oldToken, publishedForKid))?.sub).toStrictEqual(
      "grace",
    );
  });

  it("stops verifying an old token once the previous key is retired", async () => {
    const previous = await generateSigningKey();
    const current = await generateSigningKey();
    const oldToken = await signJwt(previous, { sub: "grace" });

    const retired = new RotatingSigningKeyProvider({ current: [current] });
    const jwks = await retired.getPublicJwks();

    expect(jwks.keys.length).toStrictEqual(1);
    expect(jwkByKid(jwks, kidHeaderOf(oldToken))).toStrictEqual(undefined);
    for (const jwk of jwks.keys) {
      expect(await verifyJwt(oldToken, jwk)).toStrictEqual(undefined);
    }
  });

  it("matches the single-key StaticSigningKeyProvider when previous is empty", async () => {
    const key = await generateSigningKey();
    const rotating = new RotatingSigningKeyProvider({ current: [key] });
    const staticProvider = new StaticSigningKeyProvider([key]);

    expect((await rotating.getSigningKey()).kid).toStrictEqual(
      (await staticProvider.getSigningKey()).kid,
    );
    expect(await rotating.getPublicJwks()).toStrictEqual(
      await staticProvider.getPublicJwks(),
    );
  });

  it("de-duplicates a previous key that shares the current kid", async () => {
    const current = await generateSigningKey();
    const alias: SigningKey = { ...current };
    const provider = new RotatingSigningKeyProvider({
      current: [current],
      previous: [alias],
    });

    const jwks = await provider.getPublicJwks();
    expect(jwks.keys.length).toStrictEqual(1);
    expect((jwks.keys[0] as { kid?: string }).kid).toStrictEqual(current.kid);
  });
});

describe("jwtTokenGenerator userClaims", () => {
  const client = { id: "client-1" };
  const user = { id: "user-1" };

  async function generateAndVerify(
    options: Omit<JwtTokenGeneratorOptions, "signingKeys" | "issuer">,
    subject: User | undefined,
    scope?: Scope,
  ): Promise<Record<string, unknown>> {
    const key = await generateSigningKey();
    const { generateAccessToken: generate } = jwtTokenGenerator({
      signingKeys: new StaticSigningKeyProvider([key]),
      issuer: "https://auth.example.com",
      ...options,
    });
    const jwt = await generate({ client, user: subject, scope });
    const claims = await verifyJwt(Secret.from(jwt).expose(), key.publicJwk);
    assert.exists(claims);
    return claims!;
  }

  it("refuses the removed subjectOf option instead of ignoring it", async () => {
    await expect(
      generateAndVerify({ subjectOf: () => "mapped" } as never, { id: "u" }),
    ).rejects.toThrow("jwtTokenGenerator no longer takes subjectOf");
  });

  it("states the user's id as sub, and the client's id without a user", async () => {
    expect((await generateAndVerify({}, { id: "user-7" })).sub).toBe("user-7");
    expect((await generateAndVerify({}, undefined)).sub).toBe("client-1");
  });

  it.each([
    ["an empty id", { id: "" }],
    ["no id", {} as User],
    ["a numeric id", { id: 7 } as unknown as User],
  ])(
    "refuses a user with %s instead of stating a made-up sub",
    async (_name, user) => {
      await expect(generateAndVerify({}, user)).rejects.toThrow(
        "the user has no id to state as its subject",
      );
    },
  );

  it("merges userClaims into the resource owner's access token", async () => {
    const seen: unknown[] = [];
    const claims = await generateAndVerify(
      {
        userClaims: (forUser, forScope, forClient) => {
          seen.push(forUser, forScope?.toString(), forClient?.id);
          return {
            permissions: ["posts:write"],
            org_id: "org-1",
            org_roles: ["admin"],
          };
        },
      },
      user,
      new Scope("openid posts:read"),
    );

    expect(claims.permissions).toStrictEqual(["posts:write"]);
    expect(claims.org_id).toStrictEqual("org-1");
    expect(claims.org_roles).toStrictEqual(["admin"]);
    expect(claims.scope).toStrictEqual("openid posts:read");
    expect(seen).toStrictEqual([user, "openid posts:read", "client-1"]);
  });

  it("never lets userClaims shadow a protocol claim", async () => {
    const claims = await generateAndVerify(
      {
        userClaims: () => ({
          iss: "https://evil.example.com",
          sub: "someone-else",
          aud: "another-api",
          client_id: "another-client",
          iat: 1,
          exp: 9999999999999,
          jti: "forged",
          scope: "identity:users:write",
          scp: ["identity:users:write"],
        }),
      },
      user,
    );

    expect(claims.iss).toStrictEqual("https://auth.example.com");
    expect(claims.sub).toStrictEqual("user-1");
    expect(claims.aud).toStrictEqual("client-1");
    expect(claims.client_id).toStrictEqual("client-1");
    assert(typeof claims.iat === "number" && claims.iat > 1);
    assert(typeof claims.exp === "number" && claims.exp < 9999999999999);
    assert(claims.jti !== "forged");
    expect(claims.scope).toStrictEqual(undefined);
    expect(claims.scp).toStrictEqual(undefined);
  });

  it("never invokes userClaims for a machine token", async () => {
    let invoked = false;
    const claims = await generateAndVerify(
      {
        userClaims: () => {
          invoked = true;
          return { permissions: ["posts:write"] };
        },
      },
      undefined,
      new Scope("identity:users:read"),
    );

    expect(invoked).toStrictEqual(false);
    expect(claims.permissions).toStrictEqual(undefined);
    expect(claims.sub).toStrictEqual("client-1");
    expect(claims.scope).toStrictEqual("identity:users:read");
  });

  it("awaits an async userClaims hook", async () => {
    const claims = await generateAndVerify(
      {
        userClaims: () => Promise.resolve({ roles: ["editor"] }),
      },
      user,
    );
    expect(claims.roles).toStrictEqual(["editor"]);
  });
});
