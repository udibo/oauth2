import { encodeBase64Url } from "../../utils/_encoding.ts";

const encoder = new TextEncoder();

function segment(value: unknown): string {
  return encodeBase64Url(encoder.encode(JSON.stringify(value)));
}

const pair = crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["sign", "verify"],
) as Promise<CryptoKeyPair>;

/** The kid of the test provider's signing key. */
export const TEST_KID = "test-key-1";

/** The JWKS a test provider publishes for {@link signTestIdToken}. */
export async function testJwks(): Promise<{ keys: JsonWebKey[] }> {
  const jwk = await crypto.subtle.exportKey("jwk", (await pair).publicKey);
  return {
    keys: [
      {
        kty: jwk.kty,
        crv: jwk.crv,
        x: jwk.x,
        y: jwk.y,
        kid: TEST_KID,
        alg: "ES256",
        use: "sig",
      } as JsonWebKey,
    ],
  };
}

/** Signs `claims` as an ES256 ID token under {@link TEST_KID}. */
export async function signTestIdToken(
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): Promise<string> {
  const input = `${segment({ alg: "ES256", typ: "JWT", kid: TEST_KID, ...header })}.${segment(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    (await pair).privateKey,
    encoder.encode(input),
  );
  return `${input}.${encodeBase64Url(new Uint8Array(signature))}`;
}
