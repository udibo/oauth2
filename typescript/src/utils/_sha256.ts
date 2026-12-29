/**
 * The base64url SHA-256 digest that PKCE, DPoP and token cache keys share.
 *
 * @module
 */

import { encodeBase64Url } from "./_encoding.ts";

/** The unpadded base64url SHA-256 digest of `text` as UTF-8. */
export async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return encodeBase64Url(new Uint8Array(digest));
}
