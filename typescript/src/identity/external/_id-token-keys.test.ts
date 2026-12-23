import { describe, expect, it } from "vitest";
import {
  MAX_JWKS_KEYS,
  providerKeySet,
  UNKNOWN_KID_REFETCH_INTERVAL_MS,
} from "./_id-token-keys.ts";
import { ExternalAuthError } from "./errors.ts";
import { signTestIdToken, testJwks } from "./_test_id_token.ts";

const JWKS_URI = "https://idp.test/jwks";

function setup(answer: () => Promise<Response> | Response) {
  let now = 1_000_000_000_000;
  const requests: RequestInit[] = [];
  const keys = providerKeySet({
    provider: "test",
    label: "Test",
    jwksUri: () => Promise.resolve(JWKS_URI),
    clock: { now: () => now },
    fetch: async (_input, init) => {
      requests.push(init ?? {});
      return await answer();
    },
  });
  return {
    keys,
    requests,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

const jwksResponse = async (): Promise<Response> =>
  Response.json(await testJwks());

describe("providerKeySet", () => {
  it("shares one JWKS fetch between concurrent verifications", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const { keys, requests } = setup(async () => {
      await gate;
      return await jwksResponse();
    });
    const token = await signTestIdToken({ sub: "user-1" });
    const pending = Promise.all([keys.verify(token), keys.verify(token)]);
    release();
    const results = await pending;
    expect(results.map((result) => result.claims.sub)).toStrictEqual([
      "user-1",
      "user-1",
    ]);
    expect(requests).toHaveLength(1);
  });

  it("refuses redirects on the JWKS request", async () => {
    const { keys, requests } = setup(jwksResponse);
    await keys.verify(await signTestIdToken({ sub: "user-1" }));
    expect(requests[0]?.redirect).toStrictEqual("error");
  });

  it("does not ask a failing JWKS endpoint again until the refetch interval passes", async () => {
    let fail = true;
    const { keys, requests, advance } = setup(async () =>
      fail ? new Response("down", { status: 503 }) : await jwksResponse(),
    );
    const token = await signTestIdToken({ sub: "user-1" });
    await expect(keys.verify(token)).rejects.toThrow(ExternalAuthError);
    fail = false;
    advance(UNKNOWN_KID_REFETCH_INTERVAL_MS - 1);
    await expect(keys.verify(token)).rejects.toThrow(
      /failed less than 30s ago/,
    );
    expect(requests).toHaveLength(1);
    advance(1);
    await expect(keys.verify(token)).resolves.toMatchObject({
      claims: { sub: "user-1" },
    });
    expect(requests).toHaveLength(2);
  });

  it("refuses a JWKS with more keys than the cap", async () => {
    const { keys } = setup(async () => {
      const [key] = (await testJwks()).keys;
      return Response.json({
        keys: Array.from({ length: MAX_JWKS_KEYS + 1 }, () => key),
      });
    });
    await expect(
      keys.verify(await signTestIdToken({ sub: "user-1" })),
    ).rejects.toThrow(`more than ${MAX_JWKS_KEYS} keys`);
  });

  it("refuses a token whose typ is not JWT before fetching keys", async () => {
    const { keys, requests } = setup(jwksResponse);
    await expect(
      keys.verify(await signTestIdToken({ sub: "user-1" }, { typ: "at+jwt" })),
    ).rejects.toThrow(/typ "at\+jwt"/);
    expect(requests).toHaveLength(0);
  });

  it("ignores an RSA key shorter than 2048 bits", async () => {
    const pair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 1024,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const encode = (value: unknown): string =>
      Buffer.from(JSON.stringify(value)).toString("base64url");
    const input = `${encode({ alg: "RS256", kid: "weak" })}.${encode({ sub: "user-1" })}`;
    const signature = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      pair.privateKey,
      new TextEncoder().encode(input),
    );
    const { keys } = setup(() =>
      Response.json({
        keys: [{ kty: "RSA", n: jwk.n, e: jwk.e, kid: "weak", alg: "RS256" }],
      }),
    );
    await expect(
      keys.verify(`${input}.${Buffer.from(signature).toString("base64url")}`),
    ).rejects.toThrow(/has no RS256 key with kid "weak"/);
  });
});
