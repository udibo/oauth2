import { Secret } from "../models/secret.ts";
import { describe, expect, it } from "vitest";
import type { AccessTokenFormat } from "../models/client.ts";
import { decodeBase64Url } from "../utils/_encoding.ts";
import {
  checkClientTokenSizes,
  DEFAULT_MAX_ACCESS_TOKEN_BYTES,
  DEFAULT_MAX_ID_TOKEN_BYTES,
  generateSigningKey,
  jwtTokenGenerator,
  type SigningAlgorithm,
  StaticSigningKeyProvider,
  signJwt,
  verifyJwt,
} from "./signing-keys.ts";

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

const decoder = new TextDecoder();

function headerOf(jwt: string): Record<string, unknown> {
  return JSON.parse(decoder.decode(decodeBase64Url(jwt.split(".")[0])));
}

interface TestClient {
  id: string;
  accessTokenSignedResponseAlg?: SigningAlgorithm;
  accessTokenFormat?: AccessTokenFormat;
  idTokenSignedResponseAlg?: SigningAlgorithm;
}

async function es256AndRs256(): Promise<StaticSigningKeyProvider> {
  return new StaticSigningKeyProvider([
    await generateSigningKey(),
    await generateSigningKey({ alg: "RS256" }),
  ]);
}

describe("per-client JWT access token algorithm", () => {
  it("signs a client's access tokens with its accessTokenSignedResponseAlg and others with the default key", async () => {
    const signingKeys = await es256AndRs256();
    const { generateAccessToken: generate } = jwtTokenGenerator({
      signingKeys,
      issuer: "https://auth.example.com",
    });

    const rs256 = await generate({
      client: { id: "rs256-client", accessTokenSignedResponseAlg: "RS256" },
    });
    const fallback = await generate({ client: { id: "plain-client" } });

    expect(headerOf(Secret.from(rs256).expose())).toMatchObject({
      alg: "RS256",
      typ: "at+jwt",
    });
    expect(headerOf(Secret.from(fallback).expose())).toMatchObject({
      alg: "ES256",
      typ: "at+jwt",
    });
    const jwks = await signingKeys.getPublicJwks();
    const rsaJwk = jwks.keys.find((key) => key.kty === "RSA")!;
    expect(await verifyJwt(Secret.from(rs256).expose(), rsaJwk)).toMatchObject({
      client_id: "rs256-client",
    });
  });

  it.runIf(mlDsaSupported)(
    "signs ML-DSA-65 access tokens for a client that asks for them",
    async () => {
      const signingKeys = new StaticSigningKeyProvider([
        await generateSigningKey(),
        await generateSigningKey({ alg: "ML-DSA-65" }),
      ]);
      const { generateAccessToken: generate } = jwtTokenGenerator({
        signingKeys,
        issuer: "https://auth.example.com",
      });

      const token = await generate({
        client: { id: "pq-api", accessTokenSignedResponseAlg: "ML-DSA-65" },
      });

      expect(headerOf(Secret.from(token).expose()).alg).toBe("ML-DSA-65");
    },
  );

  it("refuses to sign for a client whose algorithm has no current key", async () => {
    const { generateAccessToken: generate } = jwtTokenGenerator({
      signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
      issuer: "https://auth.example.com",
    });

    await expect(
      generate({
        client: { id: "rs256-client", accessTokenSignedResponseAlg: "RS256" },
      }),
    ).rejects.toThrow(
      "client rs256-client requests RS256 access tokens, but no current RS256 signing key is configured",
    );
  });
});

describe("per-client access token format", () => {
  it("issues an opaque access token to a client whose accessTokenFormat is opaque, and a JWT otherwise", async () => {
    const { generateAccessToken: generate } = jwtTokenGenerator({
      signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
      issuer: "https://auth.example.com",
    });

    const generateText = async (request: Parameters<typeof generate>[0]) =>
      Secret.from(await generate(request)).expose();
    const opaque = await generateText({
      client: { id: "opaque-client", accessTokenFormat: "opaque" },
    });
    const jwt = await generateText({
      client: { id: "jwt-client", accessTokenFormat: "jwt" },
    });
    const unset = await generateText({ client: { id: "unset-client" } });

    expect(opaque).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(jwt.split(".")).toHaveLength(3);
    expect(unset.split(".")).toHaveLength(3);
    expect(
      await generate({
        client: { id: "opaque-client", accessTokenFormat: "opaque" },
      }),
    ).not.toBe(opaque);
  });
});

describe("checkClientTokenSizes", () => {
  it("reports the expected size of each token a client would receive", async () => {
    const signingKeys = await es256AndRs256();
    const client: TestClient = {
      id: "client-1",
      idTokenSignedResponseAlg: "RS256",
    };

    const sizes = await checkClientTokenSizes(client, {
      signingKeys,
      issuer: "https://auth.example.com",
      idTokenClaims: { email: "user@example.com" },
    });
    const scoped = await checkClientTokenSizes(client, {
      signingKeys,
      issuer: "https://auth.example.com",
      idTokenClaims: { email: "user@example.com" },
      scope: "orders:read orders:write",
    });

    expect(sizes.idToken?.alg).toBe("RS256");
    expect(sizes.accessToken?.alg).toBe("ES256");
    expect(sizes.idToken!.bytes).toBeGreaterThan(400);
    expect(sizes.idToken!.bytes).toBeLessThan(DEFAULT_MAX_ID_TOKEN_BYTES);
    expect(sizes.accessToken!.bytes).toBeLessThan(
      DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    );
    expect(scoped.accessToken!.bytes).toBeGreaterThan(
      sizes.accessToken!.bytes + "orders:read orders:write".length,
    );
  });

  it("estimates an ID token with a short nonce at or a little above the size the server issues", async () => {
    const signingKeys = new StaticSigningKeyProvider([
      await generateSigningKey(),
    ]);
    const claims = { name: "Test User", email: "user@example.com" };
    const sizes = await checkClientTokenSizes(
      { id: "client-1" },
      {
        signingKeys,
        issuer: "https://auth.example.com",
        idTokenClaims: claims,
      },
    );
    const now = Math.floor(Date.now() / 1000);
    const issued = await signJwt(await signingKeys.getSigningKey(), {
      ...claims,
      sub: "user-1",
      iss: "https://auth.example.com",
      aud: "client-1",
      iat: now,
      exp: now + 3600,
    });

    expect(sizes.idToken!.bytes).toBeGreaterThanOrEqual(issued.length);
    expect(sizes.idToken!.bytes - issued.length).toBeLessThan(200);
  });

  it("accepts a token exactly at its budget and refuses it one byte under", async () => {
    const signingKeys = new StaticSigningKeyProvider([
      await generateSigningKey(),
    ]);
    const options = { signingKeys, issuer: "https://auth.example.com" };
    const { idToken, accessToken } = await checkClientTokenSizes(
      { id: "client-1" },
      options,
    );

    await expect(
      checkClientTokenSizes(
        { id: "client-1" },
        {
          ...options,
          maxIdTokenBytes: idToken!.bytes,
          maxAccessTokenBytes: accessToken!.bytes,
        },
      ),
    ).resolves.toMatchObject({ idToken, accessToken });
    await expect(
      checkClientTokenSizes(
        { id: "client-1" },
        { ...options, maxIdTokenBytes: idToken!.bytes - 1 },
      ),
    ).rejects.toThrow(
      `the ES256 ID token for client client-1 would be about ${idToken!.bytes} bytes, over the ${idToken!.bytes - 1}-byte maxIdTokenBytes budget`,
    );
  });

  it("skips the ID token for a client that never receives one", async () => {
    const sizes = await checkClientTokenSizes(
      { id: "machine" },
      {
        signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
        issuer: "https://auth.example.com",
        idToken: false,
        maxIdTokenBytes: 1,
      },
    );

    expect(sizes.idToken).toBeUndefined();
    expect(sizes.accessToken?.alg).toBe("ES256");
  });

  it("leaves out the access token for a client that gets opaque tokens", async () => {
    const sizes = await checkClientTokenSizes(
      { id: "client-1", accessTokenFormat: "opaque" },
      {
        signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
        issuer: "https://auth.example.com",
      },
    );

    expect(sizes.accessToken).toBeUndefined();
  });

  it("refuses a client whose ID token claims push it past the budget, naming the expected size", async () => {
    const signingKeys = new StaticSigningKeyProvider([
      await generateSigningKey(),
    ]);

    await expect(
      checkClientTokenSizes(
        { id: "client-1" },
        {
          signingKeys,
          issuer: "https://auth.example.com",
          idTokenClaims: { profile: "x".repeat(3000) },
        },
      ),
    ).rejects.toThrow(
      /^the ES256 ID token for client client-1 would be about \d+ bytes, over the 3900-byte maxIdTokenBytes budget$/,
    );
  });

  it("refuses an access token over a smaller budget the caller passes", async () => {
    await expect(
      checkClientTokenSizes(
        { id: "client-1" },
        {
          signingKeys: new StaticSigningKeyProvider([
            await generateSigningKey(),
          ]),
          issuer: "https://auth.example.com",
          maxAccessTokenBytes: 100,
        },
      ),
    ).rejects.toThrow(
      /^the ES256 access token for client client-1 would be about \d+ bytes, over the 100-byte maxAccessTokenBytes budget$/,
    );
  });

  it.runIf(mlDsaSupported)(
    "refuses ML-DSA-65 ID tokens under the default budget and accepts ML-DSA-44",
    async () => {
      const signingKeys = new StaticSigningKeyProvider([
        await generateSigningKey(),
        await generateSigningKey({ alg: "ML-DSA-44" }),
        await generateSigningKey({ alg: "ML-DSA-65" }),
      ]);
      const options = { signingKeys, issuer: "https://auth.example.com" };

      await expect(
        checkClientTokenSizes(
          { id: "pq-65", idTokenSignedResponseAlg: "ML-DSA-65" },
          options,
        ),
      ).rejects.toThrow(
        /^the ML-DSA-65 ID token for client pq-65 would be about \d+ bytes/,
      );
      const sizes = await checkClientTokenSizes(
        {
          id: "pq-44",
          idTokenSignedResponseAlg: "ML-DSA-44",
          accessTokenSignedResponseAlg: "ML-DSA-65",
        },
        options,
      );
      expect(sizes.idToken?.alg).toBe("ML-DSA-44");
      expect(sizes.accessToken?.alg).toBe("ML-DSA-65");
    },
  );

  it("refuses a client whose ID or access token algorithm has no current key", async () => {
    const options = {
      signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
      issuer: "https://auth.example.com",
    };

    await expect(
      checkClientTokenSizes(
        { id: "client-1", idTokenSignedResponseAlg: "RS256" },
        options,
      ),
    ).rejects.toThrow(
      "client client-1 requests RS256 ID tokens, but no current RS256 signing key is configured",
    );
    await expect(
      checkClientTokenSizes(
        { id: "client-1", accessTokenSignedResponseAlg: "RS256" },
        options,
      ),
    ).rejects.toThrow(
      "client client-1 requests RS256 access tokens, but no current RS256 signing key is configured",
    );
  });
});
