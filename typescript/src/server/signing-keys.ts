/**
 * OIDC signing keys and compact JWS signing — Web Crypto only, no
 * dependencies. Backs id_token issuance, the JWKS endpoint, and the optional
 * signed (JWT) access-token generator.
 *
 * Keys are ES256 by default. RS256 keys are available for relying parties
 * that need the algorithm OpenID Connect Core §15.1 makes mandatory to
 * implement, and ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys (FIPS 204, registered
 * for JOSE by RFC 9964) for post-quantum signatures. ML-DSA needs a runtime
 * whose Web Crypto implements it, such as Node.js 24.7 or later. A provider
 * holds at most one current key per algorithm.
 * Generate once with {@link generateSigningKey}, persist via
 * {@link exportSigningKeyJwk}, and load on boot with {@link importSigningKeyJwk}
 * so every instance of a multi-instance deploy signs with the same key (an
 * ephemeral per-instance key would fail verification across instances).
 *
 * @module
 */

import { isJwtExpired } from "../utils/_expiry.ts";
import { type Clock, epochSeconds, systemClock } from "../utils/clock.ts";
import { base64urlDecode, base64urlEncode } from "../utils/crypto.ts";
import type { AuthenticationContext } from "../models/authentication.ts";
import { snapshotAuthenticationContext } from "../utils/authentication-context.ts";
import { jwkThumbprint } from "../utils/_jwk-thumbprint.ts";
import { ServerError } from "../errors.ts";
import type { AccessTokenFormat } from "../models/client.ts";
import type { UserInterface } from "../models/user.ts";
import type { ScopeInterface, BasicScope } from "../models/scope.ts";
import { assertTokenBudget, assertTokenWithinBudget } from "./_token-budget.ts";
import type { AccessTokenRequest, TokenGenerator } from "./services/token.ts";

/** The JWS algorithms a {@link SigningKey} can sign with. */
export const SIGNING_ALGORITHMS = [
  "ES256",
  "RS256",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
] as const;

/**
 * A JWS algorithm a {@link SigningKey} can sign with: `ES256` (ECDSA P-256,
 * the default), `RS256` (RSASSA-PKCS1-v1_5 with SHA-256, at least 2048-bit),
 * or `ML-DSA-44`/`ML-DSA-65`/`ML-DSA-87` (RFC 9964, `AKP` keys). ML-DSA-44
 * makes the smallest post-quantum tokens; its 2,420-byte signature still makes
 * an ID token about 3.8 KB.
 */
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

/**
 * The default largest ID token, in bytes, the authorization server issues
 * (`maxIdTokenBytes`). A browser only guarantees 4,096 bytes per cookie, name
 * and attributes included (RFC 6265 §6.1), so this leaves room for both. With
 * typical claims, ES256, RS256 and ML-DSA-44 ID tokens fit; ML-DSA-65 and
 * ML-DSA-87 do not.
 */
export const DEFAULT_MAX_ID_TOKEN_BYTES = 3900;

/**
 * The default largest JWT access token, in bytes, that
 * {@link jwtTokenGenerator} issues (`maxTokenBytes`). Common
 * proxies cap one request header at 8 KB, and the token travels in the
 * `Authorization` header. Every algorithm fits with typical claims.
 */
export const DEFAULT_MAX_ACCESS_TOKEN_BYTES = 7900;

/** A ready-to-use signing key: private half signs, public JWK is published. */
export interface SigningKey {
  /** Key id, stamped into JWS headers and the JWKS entry. */
  kid: string;
  /** JWS algorithm the key signs with. */
  alg: SigningAlgorithm;
  /** The private key used to sign. */
  privateKey: CryptoKey;
  /** The public JWK (no private material) served from the JWKS endpoint. */
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

/**
 * Provides the server's current signing keys. A provider seam so key storage
 * and rotation stay app-owned; {@link StaticSigningKeyProvider} covers the
 * fixed-key case.
 */
export interface SigningKeyProvider {
  /**
   * The key new tokens are signed with. Without `alg`, the default key. With
   * `alg`, the current key for that algorithm; throw when there is none. A
   * provider that ignores `alg` must list only its default key's algorithm in
   * {@link SigningKeyProvider.signingAlgorithms}.
   */
  getSigningKey(alg?: SigningAlgorithm): Promise<SigningKey>;
  /** Every public key a verifier may need (current + not-yet-expired old). */
  getPublicJwks(): Promise<{ keys: JsonWebKey[] }>;
  /**
   * The algorithms this provider has a current key for, default first.
   * Discovery advertises them as `id_token_signing_alg_values_supported`, and
   * a client may only choose one of them. Omit it on a provider whose keys are
   * all ES256.
   */
  readonly signingAlgorithms?: readonly SigningAlgorithm[];
}

/** The algorithms a provider can sign with, default first (ES256 when it does not say). */
export function signingAlgorithmsOf(
  provider: SigningKeyProvider,
): readonly SigningAlgorithm[] {
  return provider.signingAlgorithms ?? ["ES256"];
}

function currentKeysByAlgorithm(
  list: readonly SigningKey[],
): Map<SigningAlgorithm, SigningKey> {
  if (!Array.isArray(list) || list.length === 0)
    throw new Error("at least one signing key is required");
  const byAlgorithm = new Map<SigningAlgorithm, SigningKey>();
  const kids = new Set<string>();
  for (const key of list) {
    if (kids.has(key.kid)) {
      throw new Error(
        `two current signing keys share the kid ${key.kid}: give each key its own kid`,
      );
    }
    kids.add(key.kid);
    if (byAlgorithm.has(key.alg)) {
      throw new Error(
        `more than one current ${key.alg} signing key: keep one current key ` +
          "per algorithm and publish retired ones as previous keys",
      );
    }
    byAlgorithm.set(key.alg, key);
  }
  return byAlgorithm;
}

function selectSigningKey(
  keys: Map<SigningAlgorithm, SigningKey>,
  alg: SigningAlgorithm | undefined,
): Promise<SigningKey> {
  const key = alg ? keys.get(alg) : keys.values().next().value;
  if (!key) {
    return Promise.reject(new Error(`no current ${alg} signing key`));
  }
  return Promise.resolve(key);
}

/**
 * A {@link SigningKeyProvider} over fixed keys: one key, or one per algorithm
 * with the first as the default.
 *
 * @example
 * ```ts
 * const provider = new StaticSigningKeyProvider([
 *   await generateSigningKey(),
 *   await generateSigningKey({ alg: "RS256" }),
 * ]);
 * ```
 */
export class StaticSigningKeyProvider implements SigningKeyProvider {
  readonly #keys: Map<SigningAlgorithm, SigningKey>;
  /** The algorithms passed at construction, default first. */
  readonly signingAlgorithms: readonly SigningAlgorithm[];

  /**
   * Fixes the keys this provider signs with and publishes.
   *
   * @throws {Error} When no key is given or two keys share an algorithm or a
   * `kid`.
   */
  constructor(keys: readonly SigningKey[]) {
    this.#keys = currentKeysByAlgorithm(keys);
    this.signingAlgorithms = [...this.#keys.keys()];
  }

  /** The default key, or the key for `alg`; rejects when there is none. */
  getSigningKey(alg?: SigningAlgorithm): Promise<SigningKey> {
    return selectSigningKey(this.#keys, alg);
  }

  /** A JWKS containing the fixed keys' public JWKs. */
  getPublicJwks(): Promise<{ keys: JsonWebKey[] }> {
    return Promise.resolve({
      keys: [...this.#keys.values()].map((key) => key.publicJwk),
    });
  }
}

/** Options for {@link RotatingSigningKeyProvider}. */
export interface RotatingSigningKeyProviderOptions {
  /**
   * The keys new tokens are signed with: one, or one per algorithm with the
   * default first. The signing key's `kid` is stamped into every JWS.
   */
  current: readonly SigningKey[];
  /**
   * Keys retired from signing but still published in JWKS so tokens minted
   * before the rotation keep verifying. Omit (or pass `[]`) for the single-key
   * steady state, where this provider behaves exactly like
   * {@link StaticSigningKeyProvider}.
   */
  previous?: readonly SigningKey[];
}

/**
 * A {@link SigningKeyProvider} for rotating the signing key through a JWKS
 * grace window: sign with {@link RotatingSigningKeyProviderOptions.current}
 * only, while {@link RotatingSigningKeyProviderOptions.previous} keys stay
 * published so outstanding tokens keep validating until they expire and every
 * consumer has refetched JWKS.
 *
 * Rotation is: promote the new key to `current`, move the old one into
 * `previous`, and hold that grace window for at least the longest token
 * lifetime before dropping the old key from `previous`. Because
 * {@link signJwt} stamps the current key's `kid` into every JWS header and each
 * published JWK carries its own `kid`, verifiers select the right key by `kid`
 * across the window. Keys are published current-first and de-duplicated by
 * `kid`.
 *
 * A single-key configuration (`previous` empty or omitted) publishes exactly
 * the one key and is behaviourally identical to
 * {@link StaticSigningKeyProvider} — adopting this provider does not change a
 * deployment that has not started a rotation.
 *
 * @example
 * ```ts
 * const provider = new RotatingSigningKeyProvider({
 *   current: [await importSigningKeyJwk(JSON.parse(currentJwk))],
 *   previous: [await importSigningKeyJwk(JSON.parse(oldJwk))],
 * });
 * ```
 */
export class RotatingSigningKeyProvider implements SigningKeyProvider {
  readonly #current: Map<SigningAlgorithm, SigningKey>;
  readonly #publicJwks: { keys: JsonWebKey[] };
  /** The algorithms of the current keys, default first. */
  readonly signingAlgorithms: readonly SigningAlgorithm[];

  /**
   * Fixes the current signing keys and the published set (current + previous).
   *
   * @throws {Error} When no current key is given or two share an algorithm or
   * a `kid`.
   */
  constructor(options: RotatingSigningKeyProviderOptions) {
    this.#current = currentKeysByAlgorithm(options.current);
    this.signingAlgorithms = [...this.#current.keys()];
    const seen = new Set<string>();
    const keys: JsonWebKey[] = [];
    for (const key of [
      ...this.#current.values(),
      ...(options.previous ?? []),
    ]) {
      if (seen.has(key.kid)) continue;
      seen.add(key.kid);
      keys.push(key.publicJwk);
    }
    this.#publicJwks = { keys };
  }

  /**
   * The default current key, or the current key for `alg` — the only keys new
   * tokens are ever signed with. Rejects when no current key has `alg`.
   */
  getSigningKey(alg?: SigningAlgorithm): Promise<SigningKey> {
    return selectSigningKey(this.#current, alg);
  }

  /** Public JWKs for the current key and every still-published previous key. */
  getPublicJwks(): Promise<{ keys: JsonWebKey[] }> {
    return Promise.resolve({ keys: [...this.#publicJwks.keys] });
  }
}

const ALGORITHM_PARAMS = {
  ES256: {
    key: { name: "ECDSA", namedCurve: "P-256" },
    sign: { name: "ECDSA", hash: "SHA-256" },
    kty: "EC",
  },
  RS256: {
    key: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    sign: { name: "RSASSA-PKCS1-v1_5" },
    kty: "RSA",
  },
  "ML-DSA-44": {
    key: { name: "ML-DSA-44" },
    sign: { name: "ML-DSA-44" },
    kty: "AKP",
  },
  "ML-DSA-65": {
    key: { name: "ML-DSA-65" },
    sign: { name: "ML-DSA-65" },
    kty: "AKP",
  },
  "ML-DSA-87": {
    key: { name: "ML-DSA-87" },
    sign: { name: "ML-DSA-87" },
    kty: "AKP",
  },
} as const;

async function withRuntimeCheck<T>(
  alg: SigningAlgorithm,
  operation: () => Promise<T>,
): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (
      ALGORITHM_PARAMS[alg].kty === "AKP" &&
      error instanceof DOMException &&
      error.name === "NotSupportedError"
    ) {
      throw new Error(
        `${alg} signing needs a runtime whose Web Crypto supports it, such as Node.js 24.7 or later`,
      );
    }
    throw error;
  }
}

const MINIMUM_RSA_MODULUS_BYTES = 256;

function isSigningAlgorithm(value: unknown): value is SigningAlgorithm {
  return SIGNING_ALGORITHMS.includes(value as SigningAlgorithm);
}

function algorithmOfJwk(jwk: JsonWebKey): SigningAlgorithm {
  const alg =
    jwk.alg === undefined ? (jwk.kty === "RSA" ? "RS256" : "ES256") : jwk.alg;
  if (!isSigningAlgorithm(alg)) {
    throw new Error(`unsupported signing key algorithm: ${String(jwk.alg)}`);
  }
  if (jwk.kty !== ALGORITHM_PARAMS[alg].kty) {
    throw new Error(
      `a ${alg} signing key must be a ${ALGORITHM_PARAMS[alg].kty} JWK`,
    );
  }
  if (
    alg === "RS256" &&
    base64urlDecode(jwk.n ?? "").length < MINIMUM_RSA_MODULUS_BYTES
  ) {
    throw new Error(
      "an RS256 signing key needs a modulus of at least 2048 bits",
    );
  }
  return alg;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function encodeSegment(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}

/**
 * Refuses options that still carry the removed `subjectOf` mapper, which an
 * untyped caller could pass and see silently ignored.
 * @throws {TypeError} When `options` has a `subjectOf` property.
 */
export function assertNoSubjectOf(options: object, owner: string): void {
  if ("subjectOf" in options) {
    throw new TypeError(
      `${owner} no longer takes subjectOf: sub is always the user's id, so ` +
        "make the subject you issued before each user's id",
    );
  }
}

/**
 * The `sub` claim for a user: its `id`.
 * @throws {ServerError} When the user's `id` is not a non-empty string.
 */
export function subjectOf(user: UserInterface): string {
  const id: unknown = user.id;
  if (typeof id !== "string" || id === "") {
    throw new ServerError("the user has no id to state as its subject");
  }
  return id;
}

function publicJwkOf(
  jwk: JsonWebKey,
  kid: string,
  alg: SigningAlgorithm,
): SigningKey["publicJwk"] {
  const material =
    alg === "RS256"
      ? { kty: jwk.kty, n: jwk.n, e: jwk.e }
      : ALGORITHM_PARAMS[alg].kty === "AKP"
        ? { kty: jwk.kty, pub: (jwk as { pub?: string }).pub }
        : { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
  return { ...material, kid, alg, use: "sig" };
}

/** Options for {@link generateSigningKey}. */
export interface GenerateSigningKeyOptions {
  /**
   * The algorithm the key signs with. RS256 keys are 2048-bit.
   *
   * @default "ES256"
   */
  alg?: SigningAlgorithm;
}

/**
 * Generate a fresh signing key (ES256 unless `alg` says otherwise) with a
 * random `kid`.
 *
 * @throws {Error} When `alg` is unsupported, or names ML-DSA on a runtime
 * whose Web Crypto lacks it.
 */
export async function generateSigningKey(
  options: GenerateSigningKeyOptions = {},
): Promise<SigningKey> {
  const alg = options.alg ?? "ES256";
  if (!isSigningAlgorithm(alg)) {
    throw new Error(`unsupported signing key algorithm: ${String(alg)}`);
  }
  const params =
    alg === "RS256"
      ? {
          ...ALGORITHM_PARAMS.RS256.key,
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
        }
      : ALGORITHM_PARAMS[alg].key;
  const pair = (await withRuntimeCheck(alg, () =>
    crypto.subtle.generateKey(params, true, ["sign", "verify"]),
  )) as CryptoKeyPair;
  const kid = crypto.randomUUID();
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    kid,
    alg,
    privateKey: pair.privateKey,
    publicJwk: publicJwkOf(jwk, kid, alg),
  };
}

/**
 * Export a signing key (including private material) as a JWK for persistence
 * — e.g. into a secret-manager entry the app loads on boot. Guard it like any
 * credential.
 */
export async function exportSigningKeyJwk(
  key: SigningKey,
): Promise<JsonWebKey & { kid: string }> {
  const jwk = await crypto.subtle.exportKey("jwk", key.privateKey);
  return { ...jwk, kid: key.kid, alg: key.alg };
}

/**
 * Import a signing key previously exported with {@link exportSigningKeyJwk}.
 * The algorithm is the JWK's `alg`, or `RS256` for an RSA key and `ES256`
 * otherwise when it has none; an ML-DSA key is an RFC 9964 `AKP` JWK, whose
 * `alg` is required. A JWK that sets a `kid` keeps it. One without a
 * `kid` gets its RFC 7638 JWK thumbprint (base64url SHA-256 of the public
 * key), so every instance importing the same key publishes and stamps the
 * same `kid`.
 *
 * @throws {Error} When the `alg` is unsupported or does not match the key
 * type, an RSA modulus is shorter than 2048 bits, the key does not import,
 * its public members do not verify a signature its private key makes, or it
 * is ML-DSA on a runtime whose Web Crypto lacks it.
 */
export async function importSigningKeyJwk(
  jwk: JsonWebKey & { kid?: string },
): Promise<SigningKey> {
  const alg = algorithmOfJwk(jwk);
  const privateKey = await withRuntimeCheck(alg, () =>
    crypto.subtle.importKey("jwk", jwk, ALGORITHM_PARAMS[alg].key, true, [
      "sign",
    ]),
  );
  const kid = jwk.kid ?? (await jwkThumbprint(jwk));
  const key: SigningKey = {
    kid,
    alg,
    privateKey,
    publicJwk: publicJwkOf(jwk, kid, alg),
  };
  if (!(await verifyJwt(await signJwt(key, {}), key.publicJwk))) {
    throw new Error(
      `the ${alg} signing key's public half does not verify its own signature`,
    );
  }
  return key;
}

/**
 * Sign a compact JWS (`header.payload.signature`) with the given key —
 * the primitive behind id_tokens and JWT access tokens.
 */
export async function signJwt(
  key: SigningKey,
  payload: Record<string, unknown>,
  header: Record<string, unknown> = {},
): Promise<string> {
  const signingInput = `${encodeSegment({
    alg: key.alg,
    typ: "JWT",
    kid: key.kid,
    ...header,
  })}.${encodeSegment(payload)}`;
  const signature = await crypto.subtle.sign(
    ALGORITHM_PARAMS[key.alg].sign,
    key.privateKey,
    encoder.encode(signingInput),
  );
  return `${signingInput}.${base64urlEncode(new Uint8Array(signature))}`;
}

/** Options for {@link verifyJwt}. */
export interface VerifyJwtOptions {
  /**
   * Accept a payload whose `exp` has passed. Only for a token used as a
   * **hint** rather than as authority — OIDC RP-Initiated Logout's
   * `id_token_hint` is the case this exists for, since the id_token naming the
   * session to end has usually outlived its own lifetime by the time anyone
   * logs out. Never set it for a token that authorizes something.
   *
   * @default false
   */
  ignoreExpiration?: boolean;
  /** Time source for the `exp` check. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * Verify a compact JWS against a public JWK and return its payload, or
 * `undefined` when the signature (or shape) is invalid, the header's `alg` is
 * not the key's algorithm, or a numeric `exp` is not in the future. The key's
 * algorithm is its JWK `alg`, else `RS256` for an RSA key and `ES256`
 * otherwise. It checks nothing else: a payload with no `exp` passes, and
 * `iss`, `aud`, and `nbf` are the caller's to check. Exported for tests and lightweight
 * in-process verification; production resource servers should verify against
 * the JWKS endpoint with their JOSE library of choice.
 */
export async function verifyJwt(
  jwt: string,
  publicJwk: JsonWebKey,
  options: VerifyJwtOptions = {},
): Promise<Record<string, unknown> | undefined> {
  const parts = jwt.split(".");
  if (parts.length !== 3) return undefined;
  const [headerPart, payloadPart, signaturePart] = parts;
  try {
    const alg = algorithmOfJwk(publicJwk);
    const header: unknown = JSON.parse(
      decoder.decode(base64urlDecode(headerPart)),
    );
    if ((header as { alg?: unknown } | null)?.alg !== alg) return undefined;
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      publicJwk,
      ALGORITHM_PARAMS[alg].key,
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      ALGORITHM_PARAMS[alg].sign,
      publicKey,
      new Uint8Array(base64urlDecode(signaturePart)),
      encoder.encode(`${headerPart}.${payloadPart}`),
    );
    if (!valid) return undefined;
    const payload: Record<string, unknown> = JSON.parse(
      decoder.decode(base64urlDecode(payloadPart)),
    );
    if (
      !options.ignoreExpiration &&
      isJwtExpired(payload.exp, (options.clock ?? systemClock).now(), 0, false)
    ) {
      return undefined;
    }
    return payload;
  } catch {
    return undefined;
  }
}

/** Options for {@linkcode jwtTokenGenerator}. */
export interface JwtTokenGeneratorOptions {
  /** Keys the tokens are signed with (also served from JWKS). */
  signingKeys: SigningKeyProvider;
  /** The `iss` claim — must match the advertised issuer. */
  issuer: string;
  /**
   * The `aud` claim — per RFC 9068 an identifier of the resource server(s)
   * the token is intended for (e.g. `https://api.example.com`). Defaults to
   * the client id, which single-resource validators must then accept.
   * The request's `resource` overrides this default, restricting the JWT to
   * that exact target.
   */
  audience?: string;
  /**
   * Upper bound in seconds on the `exp` claim. Defaults to 3600. The claim
   * is the earlier of this and the request's `expiresAt`, the expiry the
   * grant stores (already clamped to any refresh-family cap), so an offline
   * verifier never accepts the token past the server's own expiry.
   */
  lifetimeSeconds?: number;
  /**
   * Largest access token, in bytes, the generator issues. A token over it is
   * refused with a `ServerError` that names its size, instead of being issued
   * to a client or API that cannot carry it. Defaults to
   * {@link DEFAULT_MAX_ACCESS_TOKEN_BYTES}; `Infinity` turns the check off.
   */
  maxTokenBytes?: number;
  /** Time source for `iat` and the default `exp`. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
  /**
   * Extra claims for the resource owner's tokens — the same seam
   * `AuthorizationServer`'s `userClaims` option gives the id_token, so one
   * claims computation can feed both. Called only when a user is present: a
   * client-credentials token has no resource owner, so it never carries user
   * claims. The protocol claims (`iss`, `sub`, `aud`, `client_id`, `iat`,
   * `exp`, `jti`, `scope`, `act`, `cnf`) always win — a returned claim under one of those
   * names is discarded, never merged.
   * The fourth argument is the token's recorded authentication event. Return
   * its fields to emit them, without consulting a newer session.
   */
  userClaims?: (
    user: unknown,
    scope?: { toString(): string } | null,
    client?: { id: string },
    authenticationContext?: AuthenticationContext,
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;
}

/**
 * A {@linkcode TokenGenerator} that issues **signed JWT access tokens**
 * (RFC 9068 `at+jwt`), which resource servers can validate offline against
 * the JWKS endpoint, and opaque refresh tokens. A client whose
 * `accessTokenFormat` is `"opaque"` gets an opaque access token instead.
 *
 * Your token store persists the JWT string like any access token, so
 * revocation and introspection work as with opaque tokens for readers that
 * consult the store. A resource server that verifies the JWT offline against
 * JWKS does not see a revocation and accepts the token until its `exp`.
 *
 * @throws {ServerError} From `generateAccessToken`, when a token exceeds
 * `maxTokenBytes`.
 *
 * @example
 * ```ts
 * import {
 *   jwtTokenGenerator,
 *   StaticSigningKeyProvider,
 * } from "@udibo/oauth2/server/authorization";
 *
 * declare const signingKeys: StaticSigningKeyProvider;
 * const tokenGenerator = jwtTokenGenerator({
 *   signingKeys,
 *   issuer: "https://auth.example.com",
 * });
 * ```
 */
export function jwtTokenGenerator<
  Client extends JwtAccessTokenClient,
  User extends UserInterface,
  Scope extends ScopeInterface = BasicScope,
>(options: JwtTokenGeneratorOptions): TokenGenerator<Client, User, Scope> {
  assertNoSubjectOf(options, "jwtTokenGenerator");
  const lifetime = options.lifetimeSeconds ?? 3600;
  const maxTokenBytes = options.maxTokenBytes ?? DEFAULT_MAX_ACCESS_TOKEN_BYTES;
  assertTokenBudget(maxTokenBytes, "maxTokenBytes");
  const clock = options.clock ?? systemClock;
  const generateAccessToken = async ({
    client,
    user,
    scope,
    authenticationContext,
    expiresAt,
    resource,
    extensions,
  }: AccessTokenRequest<Client, User, Scope>): Promise<string> => {
    if (client.accessTokenFormat === "opaque") return opaqueAccessToken();
    const event = user
      ? snapshotAuthenticationContext(authenticationContext)
      : undefined;
    const key = await clientSigningKey(
      options.signingKeys,
      client,
      client.accessTokenSignedResponseAlg,
      "access tokens",
    );
    const now = epochSeconds(clock);
    const extraClaims =
      user && options.userClaims
        ? await options.userClaims(user, scope, client, event)
        : undefined;
    const storedExp = expiresAt
      ? Math.floor(expiresAt.getTime() / 1000)
      : now + lifetime;
    const payload: Record<string, unknown> = {
      ...extraClaims,
      iss: options.issuer,
      sub: user ? subjectOf(user) : client.id,
      client_id: client.id,
      aud: resource ?? options.audience ?? client.id,
      iat: now,
      exp: Math.min(now + lifetime, storedExp),
      jti: crypto.randomUUID(),
    };
    const scopeText = scope?.toString();
    if (scopeText) payload.scope = scopeText;
    else delete payload.scope;
    if (extensions?.actor) payload.act = extensions.actor;
    else delete payload.act;
    if (extensions?.confirmation) {
      payload.cnf = { jkt: extensions.confirmation.jkt };
    } else delete payload.cnf;
    const token = await signJwt(key, payload, { typ: "at+jwt" });
    assertTokenWithinBudget(token, maxTokenBytes, {
      kind: "access token",
      alg: key.alg,
      clientId: client.id,
      option: "maxTokenBytes",
      advice:
        "raise maxTokenBytes if every resource server accepts larger headers",
    });
    return token;
  };
  return {
    generateAccessToken,
    generateRefreshToken: () => Promise.resolve(opaqueAccessToken()),
  };
}

/**
 * The client fields {@link jwtTokenGenerator} reads: a
 * `ClientInterface` satisfies it.
 */
export interface JwtAccessTokenClient {
  /** The client's identifier, the token's `client_id`. */
  id: string;
  /** The algorithm to sign this client's access tokens with. */
  accessTokenSignedResponseAlg?: SigningAlgorithm;
  /** `"opaque"` issues a random access token instead of a JWT. */
  accessTokenFormat?: AccessTokenFormat;
}

function opaqueAccessToken(): string {
  return base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
}

/**
 * The current key for a client's requested algorithm, or the provider's
 * default key when it requests none.
 */
export async function clientSigningKey(
  signingKeys: SigningKeyProvider,
  client: { id: string },
  alg: SigningAlgorithm | undefined,
  kind: string,
): Promise<SigningKey> {
  if (alg === undefined) return await signingKeys.getSigningKey();
  if (!signingAlgorithmsOf(signingKeys).includes(alg)) {
    throw new ServerError(
      `client ${client.id} requests ${alg} ${kind}, but no current ${alg} signing key is configured`,
    );
  }
  const key = await signingKeys.getSigningKey(alg);
  if (key.alg !== alg) {
    throw new ServerError(
      `the signing key provider returned a ${key.alg} key for ${alg}`,
    );
  }
  return key;
}

/** The algorithm and expected length of one token. */
export interface TokenSize {
  /** The algorithm the token is signed with. */
  alg: SigningAlgorithm;
  /** The token's expected length in bytes. */
  bytes: number;
}

/** The expected sizes {@link checkClientTokenSizes} reports. */
export interface ClientTokenSizes {
  /** The client's ID token; absent when `idToken: false` skipped it. */
  idToken?: TokenSize;
  /** The client's JWT access token; absent when it gets opaque tokens. */
  accessToken?: TokenSize;
}

/** Options for {@link checkClientTokenSizes}. */
export interface CheckClientTokenSizesOptions {
  /** The provider the server signs with. */
  signingKeys: SigningKeyProvider;
  /** Time source for the sample tokens' `iat`. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
  /**
   * `false` skips the ID token, for a client whose grants never issue one,
   * such as a client-credentials-only client. Defaults to `true`.
   */
  idToken?: boolean;
  /** The issuer the tokens carry. */
  issuer: string;
  /**
   * Claims a typical user of this client receives in the ID token, as
   * `userClaims` returns them. Use the largest realistic values.
   */
  idTokenClaims?: Record<string, unknown>;
  /** Extra claims a typical user receives in the access token. */
  accessTokenClaims?: Record<string, unknown>;
  /** The `sub` the tokens carry. Defaults to a 36-character placeholder. */
  subject?: string;
  /** The access token's `aud`. Defaults to the client id. */
  audience?: string;
  /** The `scope` the access token carries. */
  scope?: string;
  /** The ID token budget. Defaults to {@link DEFAULT_MAX_ID_TOKEN_BYTES}. */
  maxIdTokenBytes?: number;
  /**
   * The access token budget. Defaults to
   * {@link DEFAULT_MAX_ACCESS_TOKEN_BYTES}.
   */
  maxAccessTokenBytes?: number;
}

const PLACEHOLDER_ID = "00000000-0000-0000-0000-000000000000";
const PLACEHOLDER_43 = "x".repeat(43);

/**
 * Check, when a client is created or its settings change, that the tokens it
 * would receive fit their size budgets, so a choice such as ML-DSA-65 ID
 * tokens is refused at configuration time instead of failing every sign-in.
 *
 * Signs representative tokens with the client's algorithms and returns their
 * expected sizes. The estimate assumes a 43-character nonce, `auth_time` and
 * a DPoP binding; a longer nonce, an `acr` claim or a token-exchange `act`
 * claim makes the issued token larger, and issuance still enforces the budget
 * then. Throws when an algorithm the client requests has no current key, or
 * when a token would exceed its budget, naming the expected size.
 *
 * @example
 * ```ts
 * import {
 *   checkClientTokenSizes,
 *   generateSigningKey,
 *   StaticSigningKeyProvider,
 * } from "@udibo/oauth2/server/authorization";
 *
 * const signingKeys = new StaticSigningKeyProvider([await generateSigningKey()]);
 * const sizes = await checkClientTokenSizes(
 *   { id: "dashboard", idTokenSignedResponseAlg: "ES256" },
 *   {
 *     signingKeys,
 *     issuer: "https://auth.example.com",
 *     idTokenClaims: { name: "Ada Lovelace", email: "ada@example.com" },
 *   },
 * );
 * console.log(sizes.idToken?.bytes);
 * ```
 */
export async function checkClientTokenSizes(
  client: JwtAccessTokenClient & {
    idTokenSignedResponseAlg?: SigningAlgorithm;
  },
  options: CheckClientTokenSizesOptions,
): Promise<ClientTokenSizes> {
  const maxIdTokenBytes = options.maxIdTokenBytes ?? DEFAULT_MAX_ID_TOKEN_BYTES;
  assertTokenBudget(maxIdTokenBytes, "maxIdTokenBytes");
  const maxAccessTokenBytes =
    options.maxAccessTokenBytes ?? DEFAULT_MAX_ACCESS_TOKEN_BYTES;
  assertTokenBudget(maxAccessTokenBytes, "maxAccessTokenBytes");
  const subject = options.subject ?? PLACEHOLDER_ID;
  const now = epochSeconds(options.clock ?? systemClock);

  const sizes: ClientTokenSizes = {};
  if (options.idToken !== false) {
    const idKey = await clientSigningKey(
      options.signingKeys,
      client,
      client.idTokenSignedResponseAlg,
      "ID tokens",
    );
    const idToken = await signJwt(idKey, {
      sub: subject,
      ...options.idTokenClaims,
      iss: options.issuer,
      aud: client.id,
      iat: now,
      exp: now + 3600,
      nonce: PLACEHOLDER_43,
      auth_time: now,
    });
    sizes.idToken = { alg: idKey.alg, bytes: idToken.length };
    assertExpectedSize(
      client,
      "ID token",
      sizes.idToken,
      maxIdTokenBytes,
      "maxIdTokenBytes",
    );
  }

  if (client.accessTokenFormat === "opaque") return sizes;
  const accessKey = await clientSigningKey(
    options.signingKeys,
    client,
    client.accessTokenSignedResponseAlg,
    "access tokens",
  );
  const payload: Record<string, unknown> = {
    ...options.accessTokenClaims,
    iss: options.issuer,
    sub: subject,
    client_id: client.id,
    aud: options.audience ?? client.id,
    iat: now,
    exp: now + 3600,
    jti: PLACEHOLDER_ID,
    cnf: { jkt: PLACEHOLDER_43 },
  };
  if (options.scope) payload.scope = options.scope;
  const accessToken = await signJwt(accessKey, payload, { typ: "at+jwt" });
  sizes.accessToken = { alg: accessKey.alg, bytes: accessToken.length };
  assertExpectedSize(
    client,
    "access token",
    sizes.accessToken,
    maxAccessTokenBytes,
    "maxAccessTokenBytes",
  );
  return sizes;
}

function assertExpectedSize(
  client: { id: string },
  kind: string,
  size: TokenSize,
  budget: number,
  option: string,
): void {
  if (size.bytes <= budget) return;
  throw new Error(
    `the ${size.alg} ${kind} for client ${client.id} would be about ${size.bytes} bytes, over the ${budget}-byte ${option} budget`,
  );
}
