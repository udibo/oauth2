import {
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
} from "jose";
import { describe, expect, it } from "vitest";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  importSigningKeyJwk,
  type SigningAlgorithm,
  signJwt,
  verifyJwt,
} from "./signing-keys.ts";

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

const ALGORITHMS: { alg: SigningAlgorithm; mlDsa: boolean }[] = [
  { alg: "ES256", mlDsa: false },
  { alg: "RS256", mlDsa: false },
  { alg: "ML-DSA-44", mlDsa: true },
  { alg: "ML-DSA-65", mlDsa: true },
  { alg: "ML-DSA-87", mlDsa: true },
];

describe("interoperability with jose", () => {
  for (const { alg, mlDsa } of ALGORITHMS) {
    describe.runIf(!mlDsa || mlDsaSupported)(alg, () => {
      it("issues tokens jose verifies against the published JWKS", async () => {
        const key = await generateSigningKey({ alg });
        const jwt = await signJwt(key, {
          iss: "https://auth.example.com",
          sub: "user-1",
        });

        const { payload, protectedHeader } = await jwtVerify(
          jwt,
          createLocalJWKSet({ keys: [key.publicJwk] }),
          { issuer: "https://auth.example.com", algorithms: [alg] },
        );

        expect(payload.sub).toBe("user-1");
        expect(protectedHeader.alg).toBe(alg);
        expect(protectedHeader.kid).toBe(key.kid);
      });

      it("verifies tokens jose signs with an exported key", async () => {
        const key = await generateSigningKey({ alg });
        const privateKey = await importJWK(await exportSigningKeyJwk(key), alg);
        const jwt = await new SignJWT({ sub: "user-2" })
          .setProtectedHeader({ alg, kid: key.kid })
          .sign(privateKey);

        expect((await verifyJwt(jwt, key.publicJwk))?.sub).toBe("user-2");
      });

      it("imports a private JWK that jose generated", async () => {
        const pair = await generateKeyPair(alg, { extractable: true });
        const jwk = { ...(await exportJWK(pair.privateKey)), alg };

        const key = await importSigningKeyJwk(jwk);
        const jwt = await signJwt(key, { sub: "user-3" });

        expect(key.alg).toBe(alg);
        expect(
          (await jwtVerify(jwt, pair.publicKey, { algorithms: [alg] })).payload
            .sub,
        ).toBe("user-3");
      });
    });
  }
});
