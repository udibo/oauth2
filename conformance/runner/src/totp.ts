import { createHmac } from "node:crypto";

/** The TOTP parameters a scenario's `$totp` may set. */
export interface TotpSpec {
  secret: string;
  algorithm?: "SHA-1" | "SHA-256" | "SHA-512";
  digits?: number;
  period_ms?: number;
  offset_ms?: number;
}

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** Decodes unpadded or padded RFC 4648 base32, ignoring case. */
export function base32Decode(text: string): Buffer {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of text.toUpperCase().replace(/=+$/, "")) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) throw new Error(`invalid base32 character ${JSON.stringify(char)}`);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

/**
 * An RFC 6238 code computed independently of every library under test, so a
 * scenario's expected code never comes from the implementation it checks.
 */
export function totpCode(key: Buffer, atMs: number, spec: Omit<TotpSpec, "secret"> = {}): string {
  const period = spec.period_ms ?? 30_000;
  const digits = spec.digits ?? 6;
  const step = Math.floor((atMs + (spec.offset_ms ?? 0)) / period);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hash = { "SHA-1": "sha1", "SHA-256": "sha256", "SHA-512": "sha512" }[spec.algorithm ?? "SHA-1"];
  const mac = createHmac(hash, key).update(counter).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 10 ** digits).padStart(digits, "0");
}
