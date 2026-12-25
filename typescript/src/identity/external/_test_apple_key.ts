import { encodeBase64 } from "../../utils/_encoding.ts";

export async function generateP8(
  namedCurve: "P-256" | "P-384" = "P-256",
): Promise<{ pem: string; publicKey: CryptoKey }> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  const body = encodeBase64(new Uint8Array(pkcs8)).replace(/(.{64})/g, "$1\n");
  const pem = `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`;
  return { pem, publicKey: pair.publicKey };
}
