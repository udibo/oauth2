import { jwkThumbprint } from "../utils/_jwk-thumbprint.ts";
import { base64urlEncode } from "../utils/crypto.ts";

const encoder = new TextEncoder();

export interface ProofKey {
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
  jkt: string;
}

export async function generateProofKey(): Promise<ProofKey> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const { kty, crv, x, y } = await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  );
  const publicJwk = { kty, crv, x, y };
  return {
    privateKey: pair.privateKey,
    publicJwk,
    jkt: await jwkThumbprint(publicJwk),
  };
}

function segment(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}

export async function accessTokenHash(accessToken: string): Promise<string> {
  return base64urlEncode(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", encoder.encode(accessToken)),
    ),
  );
}

export async function createProof(
  key: ProofKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): Promise<string> {
  const input = `${segment({
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: key.publicJwk,
    ...header,
  })}.${segment({
    jti: crypto.randomUUID(),
    iat: Math.floor(Date.now() / 1000),
    ...claims,
  })}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    encoder.encode(input),
  );
  return `${input}.${base64urlEncode(new Uint8Array(signature))}`;
}
