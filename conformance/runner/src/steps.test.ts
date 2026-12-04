import { createHash } from "node:crypto";

import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";

import { STEPS } from "./steps.ts";

describe("dpop steps", () => {
  it("signs a proof with the key's public JWK in the header, the request in the claims and iat from the harness clock", async () => {
    const { key, key_jkt } = await STEPS.dpop_key!({ as: "key" });
    const { proof } = await STEPS.dpop!({
      as: "proof",
      key,
      method: "GET",
      url: "https://rs.example/resource",
      access_token: "token-value",
      nonce: "n-1",
      jti: "fixed",
      now: 1767225600,
      iat_offset: -120,
    });
    const header = decodeProtectedHeader(proof as string);
    expect(header).toMatchObject({ typ: "dpop+jwt", alg: "ES256" });
    expect(header.jwk).not.toHaveProperty("d");
    const claims = decodeJwt(proof as string);
    expect(claims).toMatchObject({
      htm: "GET",
      htu: "https://rs.example/resource",
      jti: "fixed",
      nonce: "n-1",
      ath: createHash("sha256").update("token-value").digest("base64url"),
    });
    expect(claims.iat).toStrictEqual(1767225480);
    await jwtVerify(proof as string, await importJWK(header.jwk!, "ES256"));
    expect(key_jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
