/**
 * Signature verification for ID tokens an external provider issues, against
 * the provider's published JWKS. Internal to the connectors.
 *
 * @module
 */

import type { Clock } from "../../utils/clock.ts";
import { packageDeadlineSignal } from "../../utils/_default-fetch.ts";
import { toArrayBuffer } from "../../utils/_buffer.ts";
import { base64urlEncode } from "../../utils/crypto.ts";
import {
  decodeCanonicalBase64Url,
  isCanonicalBase64Url,
} from "../../utils/_encoding.ts";
import {
  describeError,
  PROVIDER_REQUEST_TIMEOUT_MS,
  quoteProviderValue,
  readProviderText,
} from "./_shared.ts";
import { ExternalAuthError } from "./errors.ts";

/** How long a fetched JWKS is reused before it is fetched again. */
export const ID_TOKEN_JWKS_TTL_MS: number = 60 * 60 * 1000;

/**
 * The shortest time between two JWKS fetches caused by an ID token whose
 * `kid` the cached set lacks, so a stream of unknown kids cannot turn every
 * sign-in into a fetch.
 */
export const UNKNOWN_KID_REFETCH_INTERVAL_MS: number = 30 * 1000;

/** The ID token algorithms the connectors verify unless told otherwise. */
export const DEFAULT_ID_TOKEN_ALGORITHMS: readonly string[] = [
  "ES256",
  "RS256",
];

interface AlgorithmSpec {
  kty: string;
  crv?: string;
  importParams: EcKeyImportParams | RsaHashedImportParams;
  verifyParams: EcdsaParams | Algorithm;
}

const ALGORITHMS: Record<string, AlgorithmSpec> = {
  ES256: {
    kty: "EC",
    crv: "P-256",
    importParams: { name: "ECDSA", namedCurve: "P-256" },
    verifyParams: { name: "ECDSA", hash: "SHA-256" },
  },
  RS256: {
    kty: "RSA",
    importParams: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    verifyParams: { name: "RSASSA-PKCS1-v1_5" },
  },
};

type PublishedJwk = JsonWebKey & { kid?: unknown };

/** What {@link providerKeySet} needs. */
export interface ProviderKeySetOptions {
  /** The provider id errors are prefixed with. */
  provider: string;
  /** The provider's name in error messages, such as `"Apple"`. */
  label: string;
  /** Resolves the JWKS URL, such as the discovered `jwks_uri`. */
  jwksUri: () => Promise<string>;
  fetch: typeof fetch;
  clock: Clock;
  /** The `alg` values accepted; any other, `none` included, is refused. */
  algorithms?: readonly string[];
  /** Whether a token must name its key with `kid`. */
  requireKid?: boolean;
}

/** Verifies compact ID tokens against one provider's JWKS. */
export interface ProviderKeySet {
  /**
   * Checks the token's signature and returns its claims and `alg`.
   *
   * @throws {ExternalAuthError} `provider_error` when the token is malformed,
   *   uses an algorithm that is not allowed, names no published key, does not
   *   verify, or the JWKS cannot be fetched.
   */
  verify(
    idToken: string,
  ): Promise<{ claims: Record<string, unknown>; alg: string }>;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/**
 * A provider's JWKS, cached for {@link ID_TOKEN_JWKS_TTL_MS}. A token whose
 * `kid` the cached set lacks causes one more fetch, at most once every
 * {@link UNKNOWN_KID_REFETCH_INTERVAL_MS}; a fetch that fails, or a set that
 * still lacks the key, refuses the token.
 */
export function providerKeySet(options: ProviderKeySetOptions): ProviderKeySet {
  const { provider, label, clock } = options;
  const algorithms = options.algorithms ?? DEFAULT_ID_TOKEN_ALGORITHMS;
  for (const alg of algorithms) {
    if (!(alg in ALGORITHMS)) {
      throw new ExternalAuthError(
        provider,
        "configuration",
        `ID token algorithm "${alg}" is not supported; use ` +
          `${Object.keys(ALGORITHMS).join(" or ")}.`,
      );
    }
  }
  let cache: { keys: PublishedJwk[]; fetchedAt: number } | undefined;
  const fail = (message: string, cause?: unknown): ExternalAuthError =>
    new ExternalAuthError(
      provider,
      "provider_error",
      message,
      cause === undefined ? undefined : { cause },
    );

  async function fetchKeys(): Promise<PublishedJwk[]> {
    const url = await options.jwksUri();
    let res: Response;
    try {
      res = await options.fetch(url, {
        headers: { Accept: "application/json" },
        signal: packageDeadlineSignal(
          AbortSignal.timeout(PROVIDER_REQUEST_TIMEOUT_MS),
        ),
      });
    } catch (error) {
      throw fail(
        `could not reach ${label}'s JWKS endpoint (${describeError(error)}).`,
        error,
      );
    }
    if (!res.ok) {
      await res.body?.cancel();
      throw fail(`${label}'s JWKS endpoint responded with HTTP ${res.status}.`);
    }
    const text = await readProviderText(
      res,
      provider,
      `${label}'s JWKS endpoint`,
    );
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch (error) {
      throw fail(`${label}'s JWKS endpoint returned invalid JSON.`, error);
    }
    const keys = (doc as { keys?: unknown } | null)?.keys;
    if (!Array.isArray(keys)) {
      throw fail(`${label}'s JWKS endpoint returned no "keys" array.`);
    }
    const published = keys.filter(
      (key): key is PublishedJwk => typeof key === "object" && key !== null,
    );
    cache = { keys: published, fetchedAt: clock.now() };
    return published;
  }

  async function keys(): Promise<PublishedJwk[]> {
    if (cache && clock.now() - cache.fetchedAt < ID_TOKEN_JWKS_TTL_MS) {
      return cache.keys;
    }
    return await fetchKeys();
  }

  function candidates(
    set: PublishedJwk[],
    alg: string,
    kid: string | undefined,
  ): PublishedJwk[] {
    const spec = ALGORITHMS[alg];
    return set.filter(
      (jwk) =>
        (kid === undefined || jwk.kid === kid) &&
        jwk.kty === spec.kty &&
        (spec.crv === undefined || jwk.crv === spec.crv) &&
        (jwk.alg === undefined || jwk.alg === alg) &&
        (jwk.use === undefined || jwk.use === "sig") &&
        (jwk.key_ops === undefined ||
          (Array.isArray(jwk.key_ops) && jwk.key_ops.includes("verify"))),
    );
  }

  async function verifies(
    jwk: PublishedJwk,
    alg: string,
    signingInput: ArrayBuffer,
    signature: ArrayBuffer,
  ): Promise<boolean> {
    const spec = ALGORITHMS[alg];
    const publicJwk: JsonWebKey =
      spec.kty === "EC"
        ? { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true }
        : { kty: "RSA", n: jwk.n, e: jwk.e, ext: true };
    try {
      const key = await crypto.subtle.importKey(
        "jwk",
        publicJwk,
        spec.importParams,
        false,
        ["verify"],
      );
      return await crypto.subtle.verify(
        spec.verifyParams,
        key,
        signature,
        signingInput,
      );
    } catch {
      return false;
    }
  }

  function decodeSegment(
    segment: string,
    name: "header" | "payload",
  ): Record<string, unknown> {
    let value: unknown;
    try {
      if (!isCanonicalBase64Url(segment) || segment === "") {
        throw new TypeError("not canonical base64url");
      }
      value = JSON.parse(decoder.decode(decodeCanonicalBase64Url(segment)));
    } catch (error) {
      throw fail(`${label} returned a malformed id_token ${name}.`, error);
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw fail(`${label} returned a malformed id_token ${name}.`);
    }
    return value as Record<string, unknown>;
  }

  return {
    async verify(idToken) {
      const parts = idToken.split(".");
      if (parts.length !== 3) {
        throw fail(`${label} returned a malformed id_token.`);
      }
      const [headerPart, payloadPart, signaturePart] = parts;
      const header = decodeSegment(headerPart, "header");
      const claims = decodeSegment(payloadPart, "payload");
      if (!isCanonicalBase64Url(signaturePart) || signaturePart === "") {
        throw fail(`${label} returned an id_token with a malformed signature.`);
      }
      const alg = header.alg;
      if (typeof alg !== "string" || !algorithms.includes(alg)) {
        throw fail(
          `${label}'s id_token is signed with "${quoteProviderValue(alg)}", ` +
            `which is not one of ${algorithms.join(", ")}.`,
        );
      }
      if (header.crit !== undefined) {
        throw fail(
          `${label}'s id_token has a "crit" header, which is refused.`,
        );
      }
      const kid = typeof header.kid === "string" ? header.kid : undefined;
      if (header.kid !== undefined && kid === undefined) {
        throw fail(`${label}'s id_token has a "kid" that is not a string.`);
      }
      if (options.requireKid && (kid === undefined || kid === "")) {
        throw fail(
          `${label}'s id_token header has no "kid" — refusing to bind it to ` +
            `an arbitrary JWKS key.`,
        );
      }
      const signingInput = toArrayBuffer(
        encoder.encode(`${headerPart}.${payloadPart}`),
      );
      const signature = toArrayBuffer(decodeCanonicalBase64Url(signaturePart));
      let set = candidates(await keys(), alg, kid);
      if (
        set.length === 0 &&
        kid !== undefined &&
        cache !== undefined &&
        clock.now() - cache.fetchedAt >= UNKNOWN_KID_REFETCH_INTERVAL_MS
      ) {
        set = candidates(await fetchKeys(), alg, kid);
      }
      if (set.length === 0) {
        throw fail(
          `${label}'s JWKS has no ${alg} key` +
            (kid === undefined
              ? ""
              : ` with kid "${quoteProviderValue(kid)}"`) +
            ` — the id_token was signed by a key ${label} does not publish.`,
        );
      }
      for (const jwk of set) {
        if (await verifies(jwk, alg, signingInput, signature)) {
          return { claims, alg };
        }
      }
      throw fail(
        `${label}'s id_token signature did not verify against its JWKS.`,
      );
    },
  };
}

/**
 * The `at_hash` an access token gives under `alg`: the left half of its
 * SHA-256 digest, base64url (OpenID Connect Core 1.0 §3.1.3.6).
 */
export async function accessTokenHash(accessToken: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(accessToken)),
  );
  return base64urlEncode(digest.subarray(0, digest.length / 2));
}
