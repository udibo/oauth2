import { createHash, randomBytes, randomUUID } from "node:crypto";

import { calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, type JWK, SignJWT } from "jose";

/**
 * A step a scenario names with `call:` for something YAML cannot say. It gets
 * the step's interpolated `with:` mapping and returns variables to add.
 * Steps use only Node built-ins and the shared fixtures, never an
 * implementation's code.
 */
export type CustomStep = (args: Record<string, unknown>) => Promise<Record<string, unknown>>;

function prefixed(args: Record<string, unknown>, fallback: string): string {
  return typeof args.as === "string" ? args.as : fallback;
}

/** The registry of `call:` steps, by name. */
export const STEPS: Record<string, CustomStep> = {
  /** A PKCE pair (RFC 7636): `<as>_verifier` and its S256 `<as>_challenge`. Default prefix `pkce`. */
  async pkce(args) {
    const name = prefixed(args, "pkce");
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    return { [`${name}_verifier`]: verifier, [`${name}_challenge`]: challenge };
  },
  /**
   * A fresh ES256 key for DPoP (RFC 9449): `<as>` holds the private JWK to
   * pass to `dpop`, and `<as>_jkt` its SHA-256 thumbprint. Default `dpop_key`.
   */
  async dpop_key(args) {
    const name = prefixed(args, "dpop_key");
    const { privateKey } = await generateKeyPair("ES256", { extractable: true });
    const jwk = await exportJWK(privateKey);
    const { d: _d, ...publicJwk } = jwk;
    return { [name]: jwk, [`${name}_jkt`]: await calculateJwkThumbprint(publicJwk) };
  },
  /**
   * A DPoP proof JWT as `<as>` (default `dpop`), signed with `key` (from
   * `dpop_key`) for `method` and `url`. Optional: `access_token` adds `ath`,
   * `nonce` adds `nonce`, `jti` fixes the id, `iat_offset` shifts `iat` in
   * seconds from the harness clock (`now`, which the runner passes), and `typ`
   * replaces `dpop+jwt`.
   */
  async dpop(args) {
    const name = prefixed(args, "dpop");
    const jwk = args.key as JWK;
    const { d: _d, ...publicJwk } = jwk;
    const claims: Record<string, unknown> = {
      htm: String(args.method ?? "POST"),
      htu: String(args.url),
      jti: typeof args.jti === "string" ? args.jti : randomUUID(),
      iat: Number(args.now) + Number(args.iat_offset ?? 0),
    };
    if (typeof args.access_token === "string") {
      claims.ath = createHash("sha256").update(args.access_token).digest("base64url");
    }
    if (typeof args.nonce === "string") claims.nonce = args.nonce;
    const proof = await new SignJWT(claims)
      .setProtectedHeader({ typ: String(args.typ ?? "dpop+jwt"), alg: "ES256", jwk: publicJwk })
      .sign(await importJWK(jwk, "ES256"));
    return { [name]: proof };
  },
  /** An unguessable value for `state` or `nonce`, as `<as>` (default `random`). */
  async random(args) {
    return { [prefixed(args, "random")]: randomBytes(16).toString("base64url") };
  },
};
