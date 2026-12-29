/**
 * Web Crypto parameters and public-key handling shared by the ID token and
 * access token signature checks.
 *
 * @module
 */

/** How Web Crypto imports a key for, and verifies, one JWS `alg`. */
export interface AlgorithmSpec {
  kty: string;
  crv?: string;
  importParams: EcKeyImportParams | RsaHashedImportParams | Algorithm;
  verifyParams: Algorithm | EcdsaParams | RsaPssParams;
}

export const ES256: AlgorithmSpec = {
  kty: "EC",
  crv: "P-256",
  importParams: { name: "ECDSA", namedCurve: "P-256" },
  verifyParams: { name: "ECDSA", hash: "SHA-256" },
};

export const RS256: AlgorithmSpec = {
  kty: "RSA",
  importParams: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
  verifyParams: { name: "RSASSA-PKCS1-v1_5" },
};

const mlDsa = (alg: string): AlgorithmSpec => ({
  kty: "AKP",
  importParams: { name: alg },
  verifyParams: { name: alg },
});

export const ML_DSA: Readonly<Record<string, AlgorithmSpec>> = {
  "ML-DSA-44": mlDsa("ML-DSA-44"),
  "ML-DSA-65": mlDsa("ML-DSA-65"),
  "ML-DSA-87": mlDsa("ML-DSA-87"),
};

/** The public members of `jwk` alone, ready to import for verification. */
export function publicJwkOf(jwk: JsonWebKey & { pub?: unknown }): JsonWebKey {
  const { kty } = jwk;
  if (kty === "EC") return { kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true };
  if (kty === "RSA") return { kty, n: jwk.n, e: jwk.e, ext: true };
  if (kty === "OKP") return { kty, crv: jwk.crv, x: jwk.x, ext: true };
  return { kty, alg: jwk.alg, pub: jwk.pub, ext: true } as JsonWebKey;
}
