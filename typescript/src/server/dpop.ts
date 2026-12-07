/**
 * DPoP (RFC 9449): proof validation and the replay store a proof's `jti` is
 * spent in, shared by the token endpoint and resource servers.
 *
 * @module
 */

import { type Clock, systemClock } from "../utils/clock.ts";
import type { Client } from "../models/client.ts";
import { InvalidDpopProofError, UseDpopNonceError } from "../errors.ts";
import { jwkThumbprint } from "../utils/_jwk-thumbprint.ts";
import { base64urlDecode, base64urlEncode } from "../utils/crypto.ts";
import { isCanonicalCompactJws } from "../utils/_encoding.ts";

/** The only proof signing algorithm this package accepts. */
export const DPOP_SIGNING_ALGORITHMS: readonly ["ES256"] = ["ES256"] as const;

const MAX_PROOF_BYTES = 8 * 1024;
const MAX_JTI_LENGTH = 256;
const REPLAY_RECORD_SLACK_SECONDS = 60;
const PRUNE_INTERVAL_MS = 1_000;
const PRIVATE_JWK_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "k"] as const;
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Spends each DPoP proof once (RFC 9449 §11.1). `spend` must be atomic: of
 * concurrent calls with one key, exactly one resolves `true`, and every later
 * call resolves `false` until `expiresAt` has passed.
 * `runDpopReplayStoreContractTests` from `@udibo/oauth2/testing/contract`
 * checks an implementation.
 *
 * @example
 * ```ts
 * import type { DpopReplayStore } from "@udibo/oauth2/server";
 *
 * declare const db: {
 *   insertIfAbsent(key: string, expiresAt: Date): Promise<boolean>;
 * };
 *
 * const replayStore: DpopReplayStore = {
 *   spend: (key, expiresAt) => db.insertIfAbsent(key, expiresAt),
 * };
 * ```
 */
export interface DpopReplayStore {
  /** Records `key` as spent until `expiresAt`; `false` when it already was. */
  spend(key: string, expiresAt: Date): Promise<boolean>;
}

/**
 * An in-process {@linkcode DpopReplayStore}. It is per process: behind a load
 * balancer each instance keeps its own record, so a proof replayed to another
 * instance inside the acceptance window is accepted there. Give a
 * multi-instance deployment a shared store.
 *
 * @example
 * ```ts
 * import { MemoryDpopReplayStore } from "@udibo/oauth2/server";
 *
 * const replayStore = new MemoryDpopReplayStore();
 * ```
 */
export class MemoryDpopReplayStore implements DpopReplayStore {
  #spent = new Map<string, number>();
  #nextPrune = 0;
  #clock: Clock;

  /** `clock` decides when spent keys expire. Defaults to {@linkcode systemClock}. */
  constructor(options: { clock?: Clock } = {}) {
    this.#clock = options.clock ?? systemClock;
  }

  /** Records `key` as spent until `expiresAt`; `false` when it already was. */
  spend(key: string, expiresAt: Date): Promise<boolean> {
    const now = this.#clock.now();
    if (now >= this.#nextPrune) {
      this.#nextPrune = now + PRUNE_INTERVAL_MS;
      for (const [spentKey, until] of this.#spent) {
        if (until <= now) this.#spent.delete(spentKey);
      }
    }
    const until = this.#spent.get(key);
    if (until !== undefined && until > now) return Promise.resolve(false);
    this.#spent.set(key, expiresAt.getTime());
    return Promise.resolve(true);
  }
}

/**
 * Server-provided DPoP nonces (RFC 9449 §8). While a nonce is required, a
 * proof without a nonce `check` accepts is answered with `use_dpop_nonce`
 * and a fresh nonce from `issue` in the `DPoP-Nonce` header. Issue and check
 * nonces from shared state when several instances serve one origin.
 *
 * @example
 * ```ts
 * import type { DpopNonceOptions } from "@udibo/oauth2/server";
 *
 * declare const nonces: {
 *   current(): Promise<string>;
 *   isCurrent(nonce: string): Promise<boolean>;
 * };
 *
 * const nonce: DpopNonceOptions = {
 *   issue: () => nonces.current(),
 *   check: (value) => nonces.isCurrent(value),
 * };
 * ```
 */
export interface DpopNonceOptions {
  /** Returns the nonce a client should put in its next proof. */
  issue(): string | Promise<string>;
  /** Whether `nonce` is one the server issued and still accepts. */
  check(nonce: string): boolean | Promise<boolean>;
  /**
   * Whether proofs from `client` must carry a nonce. Every proof needs one
   * when absent. A resource server passes no client.
   */
  required?(client?: Client): boolean | Promise<boolean>;
}

/**
 * How DPoP proofs are validated (RFC 9449 §4.3).
 *
 * @example
 * ```ts
 * import { type DpopOptions, MemoryDpopReplayStore } from "@udibo/oauth2/server";
 *
 * const dpop: DpopOptions = { replayStore: new MemoryDpopReplayStore() };
 * ```
 */
export interface DpopOptions {
  /** Where each proof's `jti` is spent. */
  replayStore: DpopReplayStore;
  /** How old a proof's `iat` may be, in seconds. Defaults to 60. */
  maxAgeSeconds?: number;
  /** How far in the future a proof's `iat` may be, in seconds. Defaults to 5. */
  maxFutureSeconds?: number;
  /** Server-provided nonces. Proofs need no nonce when absent. */
  nonce?: DpopNonceOptions;
  /**
   * Time source for the `iat` window. Defaults to the server's `clock` when
   * the server verifies the proof, and to {@linkcode systemClock} otherwise.
   */
  clock?: Clock;
}

/** What a proof is checked against by {@linkcode verifyDpopProof}. */
export interface DpopProofTarget {
  /** The request method the proof's `htm` must name. */
  method: string;
  /**
   * The request's public URI, from trusted configuration rather than the
   * `Host` header. The proof's `htu` must name it, ignoring query and
   * fragment.
   */
  url: string;
  /** The access token presented with the proof, which `ath` must hash. */
  accessToken?: string;
  /** Whether the proof must carry a nonce from {@linkcode DpopOptions.nonce}. */
  nonceRequired?: boolean;
}

/** A validated DPoP proof. */
export interface DpopProof {
  /** The RFC 7638 thumbprint of the proof key: a bound token's `cnf.jkt`. */
  jkt: string;
  /** The proof's public key. */
  jwk: JsonWebKey;
}

/**
 * Validates the request's `DPoP` header (RFC 9449 §4.3) and spends its `jti`.
 * Resolves `undefined` when the request carries no proof. The proof must be a
 * single ES256 `dpop+jwt` JWS of at most 8 KiB whose header `jwk` is a public
 * P-256 key, signed by that key, naming `target`'s method and URI, with an
 * `iat` inside the configured window and a `jti` of at most 256 characters
 * not spent before. Each proof stays spent for a minute past the end of its
 * acceptance window, so a replay at the window's edge is refused. With `target.accessToken`, its `ath` must be that token's
 * base64url SHA-256 hash.
 *
 * @throws {InvalidDpopProofError} If the proof fails any check.
 * @throws {UseDpopNonceError} If a required nonce is missing or not current;
 *   its `DPoP-Nonce` header carries a fresh one.
 *
 * @example
 * ```ts
 * import { MemoryDpopReplayStore, verifyDpopProof } from "@udibo/oauth2/server";
 *
 * const replayStore = new MemoryDpopReplayStore();
 * async function bindingOf(request: Request): Promise<string | undefined> {
 *   const proof = await verifyDpopProof(
 *     request.headers,
 *     { method: "POST", url: "https://auth.example.com/token" },
 *     { replayStore },
 *   );
 *   return proof?.jkt;
 * }
 * ```
 */
export async function verifyDpopProof(
  headers: Headers,
  target: DpopProofTarget,
  options: DpopOptions,
): Promise<DpopProof | undefined> {
  const value = headers.get("dpop");
  if (value === null) return undefined;
  if (
    value.length > MAX_PROOF_BYTES ||
    !COMPACT_JWS.test(value) ||
    !isCanonicalCompactJws(value)
  ) {
    throw new InvalidDpopProofError("DPoP proof must be a single compact JWS");
  }
  const [headerPart, payloadPart, signaturePart] = value.split(".");
  const header = decodeJson(headerPart);
  const payload = decodeJson(payloadPart);
  if (header.typ !== "dpop+jwt") {
    throw new InvalidDpopProofError("DPoP proof typ must be dpop+jwt");
  }
  if (header.alg !== "ES256") {
    throw new InvalidDpopProofError("DPoP proof alg must be ES256");
  }
  const jwk = publicP256Jwk(header.jwk);
  await assertSigned(jwk, `${headerPart}.${payloadPart}`, signaturePart);
  assertClaims(payload, target, options);
  if (target.accessToken !== undefined) {
    const ath = base64urlEncode(
      new Uint8Array(
        await crypto.subtle.digest(
          "SHA-256",
          encoder.encode(target.accessToken),
        ),
      ),
    );
    if (payload.ath !== ath) {
      throw new InvalidDpopProofError("DPoP proof ath does not match");
    }
  }
  if (target.nonceRequired && options.nonce) {
    const nonce = payload.nonce;
    if (typeof nonce !== "string" || !(await options.nonce.check(nonce))) {
      throw new UseDpopNonceError("DPoP proof needs the server nonce", {
        headers: { "DPoP-Nonce": await options.nonce.issue() },
      });
    }
  }
  const jkt = await jwkThumbprint(jwk);
  const expiresAt = new Date(
    ((payload.iat as number) +
      maxAgeOf(options) +
      REPLAY_RECORD_SLACK_SECONDS) *
      1000,
  );
  if (!(await options.replayStore.spend(`${jkt}:${payload.jti}`, expiresAt))) {
    throw new InvalidDpopProofError("DPoP proof was already used");
  }
  return { jkt, jwk };
}

function sameDpopUri(a: string, b: string): boolean {
  const left = normalizedUri(a);
  return left !== undefined && left === normalizedUri(b);
}

function normalizedUri(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
    return `${url.origin}${url.pathname}`;
  } catch {
    return undefined;
  }
}

function maxAgeOf(options: DpopOptions): number {
  return options.maxAgeSeconds ?? 60;
}

function decodeJson(segment: string): Record<string, unknown> {
  const value = parseSegment(segment);
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  throw new InvalidDpopProofError("DPoP proof is not a JSON JWS");
}

function parseSegment(segment: string): unknown {
  try {
    return JSON.parse(decoder.decode(base64urlDecode(segment)));
  } catch {
    return undefined;
  }
}

function publicP256Jwk(value: unknown): JsonWebKey {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new InvalidDpopProofError("DPoP proof jwk is missing");
  }
  const jwk = value as Record<string, unknown>;
  if (PRIVATE_JWK_MEMBERS.some((member) => member in jwk)) {
    throw new InvalidDpopProofError("DPoP proof jwk must be a public key");
  }
  if (
    jwk.kty !== "EC" ||
    jwk.crv !== "P-256" ||
    typeof jwk.x !== "string" ||
    typeof jwk.y !== "string"
  ) {
    throw new InvalidDpopProofError("DPoP proof jwk must be a P-256 EC key");
  }
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
}

async function assertSigned(
  jwk: JsonWebKey,
  signingInput: string,
  signaturePart: string,
): Promise<void> {
  let valid = false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      new Uint8Array(base64urlDecode(signaturePart)),
      encoder.encode(signingInput),
    );
  } catch {
    valid = false;
  }
  if (!valid) {
    throw new InvalidDpopProofError("DPoP proof signature is invalid");
  }
}

function assertClaims(
  payload: Record<string, unknown>,
  target: DpopProofTarget,
  options: DpopOptions,
): void {
  const { jti, htm, htu, iat } = payload;
  if (typeof jti !== "string" || jti === "" || jti.length > MAX_JTI_LENGTH) {
    throw new InvalidDpopProofError("DPoP proof jti is invalid");
  }
  if (htm !== target.method) {
    throw new InvalidDpopProofError("DPoP proof htm does not match");
  }
  if (typeof htu !== "string" || !sameDpopUri(htu, target.url)) {
    throw new InvalidDpopProofError("DPoP proof htu does not match");
  }
  if (typeof iat !== "number" || !Number.isFinite(iat)) {
    throw new InvalidDpopProofError("DPoP proof iat is invalid");
  }
  const now = (options.clock ?? systemClock).now() / 1000;
  if (
    iat < now - maxAgeOf(options) ||
    iat > now + (options.maxFutureSeconds ?? 5)
  ) {
    throw new InvalidDpopProofError("DPoP proof iat is outside the window");
  }
}
