/**
 * DPoP (RFC 9449) proofs for clients: a P-256 key the client holds and the
 * proof JWT it signs for each request.
 *
 * @module
 */

import { type Clock, epochSeconds, systemClock } from "../utils/clock.ts";
import { base64urlEncode } from "../utils/crypto.ts";

const encoder = new TextEncoder();

/**
 * A DPoP key: an ES256 private key and its public JWK. The private key from
 * {@linkcode generateDpopKey} is non-extractable.
 *
 * @example
 * ```ts
 * import { type DpopKey, generateDpopKey } from "@udibo/oauth2/client";
 *
 * const key: DpopKey = await generateDpopKey();
 * ```
 */
export interface DpopKey {
  /** The ECDSA P-256 private key proofs are signed with. */
  privateKey: CryptoKey;
  /** The public key, sent in each proof's header. */
  publicJwk: JsonWebKey;
}

/**
 * Generates a DPoP key whose private half cannot be exported, so a script
 * that reads the client's memory gets the key's handle, never its bytes.
 *
 * @example
 * ```ts
 * import { DirectClient, generateDpopKey } from "@udibo/oauth2/client";
 *
 * const client = new DirectClient({
 *   clientId: "agent",
 *   clientSecret: "secret",
 *   issuer: "https://auth.example.com",
 *   dpop: { key: await generateDpopKey() },
 * });
 * ```
 */
export async function generateDpopKey(): Promise<DpopKey> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  );
  const { kty, crv, x, y } = await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  );
  return { privateKey: pair.privateKey, publicJwk: { kty, crv, x, y } };
}

/** What a DPoP proof names, for {@linkcode createDpopProof}. */
export interface DpopProofClaims {
  /** The request method. */
  method: string;
  /** The request URL; its query and fragment are left out of `htu`. */
  url: string;
  /** The access token sent with the request, hashed into `ath`. */
  accessToken?: string;
  /** The server-provided nonce, when the server asked for one. */
  nonce?: string;
}

/**
 * Signs a DPoP proof (RFC 9449 §4.2) for one request, with a fresh `jti`
 * and the current time as `iat`.
 *
 * @example
 * ```ts
 * import { createDpopProof, generateDpopKey } from "@udibo/oauth2/client";
 *
 * const key = await generateDpopKey();
 * const proof = await createDpopProof(key, {
 *   method: "GET",
 *   url: "https://api.example.com/orders",
 *   accessToken: "access-token",
 * });
 * ```
 */
export async function createDpopProof(
  key: DpopKey,
  claims: DpopProofClaims,
  options: { clock?: Clock } = {},
): Promise<string> {
  const url = new URL(claims.url);
  const payload: Record<string, unknown> = {
    jti: crypto.randomUUID(),
    htm: claims.method.toUpperCase(),
    htu: `${url.origin}${url.pathname}`,
    iat: epochSeconds(options.clock ?? systemClock),
  };
  if (claims.accessToken !== undefined) {
    payload.ath = base64urlEncode(
      new Uint8Array(
        await crypto.subtle.digest(
          "SHA-256",
          encoder.encode(claims.accessToken),
        ),
      ),
    );
  }
  if (claims.nonce !== undefined) payload.nonce = claims.nonce;
  const input = `${segment({
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: key.publicJwk,
  })}.${segment(payload)}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    encoder.encode(input),
  );
  return `${input}.${base64urlEncode(new Uint8Array(signature))}`;
}

function segment(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}
