/**
 * OIDC signing keys and compact JWS signing — Web Crypto only, no
 * dependencies. Backs id_token issuance, the JWKS endpoint, and the optional
 * signed (JWT) access-token generator.
 *
 * Each key carries its own algorithm: ES256 (the default, with broad library
 * support) or ML-DSA-44, ML-DSA-65 or ML-DSA-87 (FIPS 204, registered for JOSE
 * by RFC 9964). ML-DSA needs a runtime whose Web Crypto implements it, such as
 * Node.js 24.7 or later. Generate once with {@link generateSigningKey}, persist via
 * {@link exportSigningKeyJwk}, and load on boot with {@link importSigningKeyJwk}
 * so every instance of a multi-instance deploy signs with the same key (an
 * ephemeral per-instance key would fail verification across instances).
 *
 * @module
 */

import { base64urlDecode, base64urlEncode } from "../utils/crypto.ts";
import type { AuthenticationContext } from "../models/authentication.ts";
import { snapshotAuthenticationContext } from "../utils/authentication-context.ts";
import { jwkThumbprint } from "../utils/_jwk-thumbprint.ts";
import type { AccessTokenExtensions } from "./services/token.ts";

/** Every JWS algorithm a {@link SigningKey} can sign with, ES256 first. */
export const SIGNING_ALGORITHMS = [
  "ES256",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
] as const;

/**
 * A JWS algorithm a {@link SigningKey} can sign with. ES256 is the default
 * everywhere one is not named. ML-DSA-44 makes the smallest post-quantum
 * tokens; its 2,420-byte signature still makes an ID token about 3.8 KB.
 */
export type SigningAlgorithm = (typeof SIGNING_ALGORITHMS)[number];

/** A ready-to-use signing key: private half signs, public JWK is published. */
export interface SigningKey {
  /** Key id, stamped into JWS headers and the JWKS entry. */
  kid: string;
  /** The JWS algorithm this key signs with, stamped into every JWS header. */
  alg: SigningAlgorithm;
  /** The private key used to sign. */
  privateKey: CryptoKey;
  /** The public JWK (no private material) served from the JWKS endpoint. */
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

/**
 * Provides the server's current signing keys, at most one per algorithm. A
 * provider seam so key storage and rotation stay app-owned;
 * {@link StaticSigningKeyProvider} covers the single-key case and
 * {@link RotatingSigningKeyProvider} several algorithms and a rotation.
 */
export interface SigningKeyProvider {
  /**
   * The key new tokens are signed with: the current key for `algorithm`, or
   * the provider's default key when it is omitted. Rejects when the provider
   * has no current key for `algorithm`. Callers check the returned key's
   * `alg`, so a provider written before algorithms could be named, which
   * ignores the argument, is refused rather than trusted.
   */
  getSigningKey(algorithm?: SigningAlgorithm): Promise<SigningKey>;
  /** Every public key a verifier may need (current + not-yet-expired old). */
  getPublicJwks(): Promise<{ keys: JsonWebKey[] }>;
  /**
   * The algorithms this provider holds a current key for, default first.
   * Discovery advertises them as `id_token_signing_alg_values_supported`.
   * When omitted, `["ES256"]` is advertised.
   */
  readonly algorithms?: readonly SigningAlgorithm[];
}

function noCurrentKey(algorithm: SigningAlgorithm): TypeError {
  return new TypeError(`No current signing key for ${algorithm}`);
}

/** A {@link SigningKeyProvider} over one fixed key. */
export class StaticSigningKeyProvider implements SigningKeyProvider {
  readonly #key: SigningKey;
  /** The fixed key's algorithm, the only one this provider signs with. */
  readonly algorithms: readonly SigningAlgorithm[];

  /** Fixes the single key this provider signs with and publishes. */
  constructor(key: SigningKey) {
    this.#key = key;
    this.algorithms = [key.alg];
  }

  /**
   * The fixed key passed at construction. Rejects when `algorithm` names
   * another algorithm.
   */
  getSigningKey(algorithm?: SigningAlgorithm): Promise<SigningKey> {
    if (algorithm !== undefined && algorithm !== this.#key.alg) {
      return Promise.reject(noCurrentKey(algorithm));
    }
    return Promise.resolve(this.#key);
  }

  /** A JWKS containing only the fixed key's public JWK. */
  getPublicJwks(): Promise<{ keys: JsonWebKey[] }> {
    return Promise.resolve({ keys: [this.#key.publicJwk] });
  }
}

/** Options for {@link RotatingSigningKeyProvider}. */
export interface RotatingSigningKeyProviderOptions {
  /**
   * The keys new tokens are signed with, at most one per algorithm. The
   * signing key's `kid` is stamped into every JWS. Pass one key, or a list to
   * offer several algorithms, such as an ES256 key and an ML-DSA key.
   */
  current: SigningKey | SigningKey[];
  /**
   * The algorithm tokens are signed with when the caller names none. Defaults
   * to the first `current` key's algorithm. Changing it switches what new
   * tokens are signed with while every key stays published.
   */
  defaultAlgorithm?: SigningAlgorithm;
  /**
   * Keys retired from signing but still published in JWKS so tokens minted
   * before the rotation keep verifying. Omit (or pass `[]`) for the single-key
   * steady state, where this provider behaves exactly like
   * {@link StaticSigningKeyProvider}.
   */
  previous?: SigningKey[];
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
 * lifetime before dropping the old key from `previous`. `current` holds one
 * key per algorithm, so each algorithm rotates on its own, and
 * {@link RotatingSigningKeyProviderOptions.defaultAlgorithm} picks the one
 * tokens are signed with when the caller names none. Because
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
 *   current: await importSigningKeyJwk(JSON.parse(currentJwk)),
 *   previous: [await importSigningKeyJwk(JSON.parse(oldJwk))],
 * });
 * ```
 *
 * @example Offering ML-DSA next to ES256
 * ```ts
 * const provider = new RotatingSigningKeyProvider({
 *   current: [
 *     await importSigningKeyJwk(JSON.parse(es256Jwk)),
 *     await importSigningKeyJwk(JSON.parse(mlDsaJwk)),
 *   ],
 *   defaultAlgorithm: "ES256",
 * });
 * ```
 */
export class RotatingSigningKeyProvider implements SigningKeyProvider {
  readonly #current: Map<SigningAlgorithm, SigningKey>;
  readonly #default: SigningKey;
  readonly #publicJwks: { keys: JsonWebKey[] };
  /** The algorithms with a current key, the default first. */
  readonly algorithms: readonly SigningAlgorithm[];

  /**
   * Fixes the current signing keys and the published set (current +
   * previous). Throws a `TypeError` when `current` is empty, holds two keys
   * for one algorithm, or has no key for `defaultAlgorithm`.
   */
  constructor(options: RotatingSigningKeyProviderOptions) {
    const current = Array.isArray(options.current)
      ? options.current
      : [options.current];
    if (current.length === 0) {
      throw new TypeError("RotatingSigningKeyProvider needs a current key");
    }
    this.#current = new Map();
    for (const key of current) {
      if (this.#current.has(key.alg)) {
        throw new TypeError(`More than one current signing key for ${key.alg}`);
      }
      this.#current.set(key.alg, key);
    }
    const defaultAlgorithm = options.defaultAlgorithm ?? current[0].alg;
    const defaultKey = this.#current.get(defaultAlgorithm);
    if (!defaultKey) throw noCurrentKey(defaultAlgorithm);
    this.#default = defaultKey;
    this.algorithms = [
      defaultAlgorithm,
      ...[...this.#current.keys()].filter((alg) => alg !== defaultAlgorithm),
    ];
    const seen = new Set<string>();
    const keys: JsonWebKey[] = [];
    for (const key of [...current, ...(options.previous ?? [])]) {
      if (seen.has(key.kid)) continue;
      seen.add(key.kid);
      keys.push(key.publicJwk);
    }
    this.#publicJwks = { keys };
  }

  /**
   * The current key for `algorithm`, or the default key when it is omitted —
   * the only keys new tokens are ever signed with. Rejects when no current key
   * has that algorithm.
   */
  getSigningKey(algorithm?: SigningAlgorithm): Promise<SigningKey> {
    if (algorithm === undefined) return Promise.resolve(this.#default);
    const key = this.#current.get(algorithm);
    return key ? Promise.resolve(key) : Promise.reject(noCurrentKey(algorithm));
  }

  /** Public JWKs for the current key and every still-published previous key. */
  getPublicJwks(): Promise<{ keys: JsonWebKey[] }> {
    return Promise.resolve({ keys: [...this.#publicJwks.keys] });
  }
}

interface AlgorithmSpec {
  kty: "EC" | "AKP";
  keyParams: EcKeyImportParams | Algorithm;
  signParams: EcdsaParams | Algorithm;
  publicMembers: readonly string[];
}

const ALGORITHMS: Record<SigningAlgorithm, AlgorithmSpec> = {
  ES256: {
    kty: "EC",
    keyParams: { name: "ECDSA", namedCurve: "P-256" },
    signParams: { name: "ECDSA", hash: "SHA-256" },
    publicMembers: ["kty", "crv", "x", "y"],
  },
  "ML-DSA-44": mlDsa("ML-DSA-44"),
  "ML-DSA-65": mlDsa("ML-DSA-65"),
  "ML-DSA-87": mlDsa("ML-DSA-87"),
};

function mlDsa(name: string): AlgorithmSpec {
  return {
    kty: "AKP",
    keyParams: { name },
    signParams: { name },
    publicMembers: ["kty", "alg", "pub"],
  };
}

function isSigningAlgorithm(value: unknown): value is SigningAlgorithm {
  return (SIGNING_ALGORITHMS as readonly unknown[]).includes(value);
}

function specOf(algorithm: SigningAlgorithm): AlgorithmSpec {
  if (!isSigningAlgorithm(algorithm)) {
    throw new TypeError(`Unsupported signing algorithm: ${String(algorithm)}`);
  }
  return ALGORITHMS[algorithm];
}

function algorithmOfJwk(jwk: JsonWebKey): SigningAlgorithm | undefined {
  if (jwk.alg === undefined) {
    return jwk.kty === "EC" && jwk.crv === "P-256" ? "ES256" : undefined;
  }
  if (!isSigningAlgorithm(jwk.alg)) return undefined;
  const spec = ALGORITHMS[jwk.alg];
  if (jwk.kty !== spec.kty) return undefined;
  if (spec.kty === "EC" && jwk.crv !== "P-256") return undefined;
  return jwk.alg;
}

function unsupportedRuntime(algorithm: SigningAlgorithm): Error {
  return new Error(
    `${algorithm} signing needs a runtime whose Web Crypto supports it, such as Node.js 24.7 or later`,
  );
}

async function withRuntimeCheck<T>(
  algorithm: SigningAlgorithm,
  operation: () => Promise<T>,
): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (
      ALGORITHMS[algorithm].kty === "AKP" &&
      error instanceof DOMException &&
      error.name === "NotSupportedError"
    ) {
      throw unsupportedRuntime(algorithm);
    }
    throw error;
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function encodeSegment(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}

/** Maps a user to a JWT `sub` claim: the user's `id` property, else the user itself. */
export function defaultSubjectOf(user: unknown): string {
  return String((user as { id?: unknown })?.id ?? user);
}

function publicJwkOf(
  jwk: JsonWebKey,
  algorithm: SigningAlgorithm,
  kid: string,
): SigningKey["publicJwk"] {
  const fields = jwk as Record<string, unknown>;
  const publicJwk: Record<string, unknown> = {};
  for (const member of ALGORITHMS[algorithm].publicMembers) {
    publicJwk[member] = fields[member];
  }
  return {
    ...publicJwk,
    kid,
    alg: algorithm,
    use: "sig",
  } as SigningKey["publicJwk"];
}

/**
 * Generate a fresh signing key with a random `kid`, for `algorithm` or ES256
 * when it is omitted. Rejects with a `TypeError` for an algorithm outside
 * {@link SIGNING_ALGORITHMS}, and with an `Error` naming the runtime
 * requirement when Web Crypto lacks ML-DSA.
 */
export async function generateSigningKey(
  algorithm: SigningAlgorithm = "ES256",
): Promise<SigningKey> {
  const spec = specOf(algorithm);
  const pair = (await withRuntimeCheck(algorithm, () =>
    crypto.subtle.generateKey(spec.keyParams, true, ["sign", "verify"]),
  )) as CryptoKeyPair;
  const kid = crypto.randomUUID();
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    kid,
    alg: algorithm,
    privateKey: pair.privateKey,
    publicJwk: publicJwkOf(jwk, algorithm, kid),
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
 * Import a signing key previously exported with {@link exportSigningKeyJwk}:
 * an EC P-256 JWK (ES256, `alg` optional) or an RFC 9964 AKP JWK whose `alg`
 * names an ML-DSA level. Rejects with a `TypeError` for any other key. A JWK
 * that sets a `kid` keeps it. One without a `kid` gets its RFC 7638 JWK
 * thumbprint (base64url SHA-256 of the public key), so every instance
 * importing the same key publishes and stamps the same `kid`.
 */
export async function importSigningKeyJwk(
  jwk: JsonWebKey & { kid?: string },
): Promise<SigningKey> {
  const algorithm = algorithmOfJwk(jwk);
  if (!algorithm) {
    throw new TypeError(
      `Cannot import a signing key with kty ${JSON.stringify(jwk.kty)} and alg ${JSON.stringify(jwk.alg)}`,
    );
  }
  const privateKey = await withRuntimeCheck(algorithm, () =>
    crypto.subtle.importKey("jwk", jwk, ALGORITHMS[algorithm].keyParams, true, [
      "sign",
    ]),
  );
  const exported =
    ALGORITHMS[algorithm].kty === "AKP"
      ? await crypto.subtle.exportKey("jwk", privateKey)
      : jwk;
  const kid = jwk.kid ?? (await jwkThumbprint(exported));
  return {
    kid,
    alg: algorithm,
    privateKey,
    publicJwk: publicJwkOf(exported, algorithm, kid),
  };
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
  const { alg: _callerAlg, ...headerFields } = header;
  const signingInput = `${encodeSegment({
    alg: key.alg,
    typ: "JWT",
    kid: key.kid,
    ...headerFields,
  })}.${encodeSegment(payload)}`;
  const signature = await crypto.subtle.sign(
    specOf(key.alg).signParams,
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
}

/**
 * Verify a compact JWS against a public JWK and return its payload, or
 * `undefined` when the signature (or shape) is invalid or a numeric `exp` is
 * not in the future. It verifies with the key's own algorithm (the JWK's
 * `alg`, or ES256 for an EC P-256 key without one) and refuses a token whose
 * header names any other algorithm. It checks nothing else: a payload with
 * no `exp` passes, and `iss`, `aud`, and `nbf` are the caller's to check. Exported for tests and lightweight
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
  const algorithm = algorithmOfJwk(publicJwk);
  if (!algorithm) return undefined;
  const spec = ALGORITHMS[algorithm];
  try {
    const header: unknown = JSON.parse(
      decoder.decode(base64urlDecode(headerPart)),
    );
    if ((header as { alg?: unknown } | null)?.alg !== algorithm) {
      return undefined;
    }
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      publicJwk,
      spec.keyParams,
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      spec.signParams,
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
      typeof payload.exp === "number" &&
      payload.exp * 1000 <= Date.now()
    ) {
      return undefined;
    }
    return payload;
  } catch {
    return undefined;
  }
}

/**
 * Build a `generateAccessToken` implementation that issues **signed JWT
 * access tokens** (RFC 9068 `at+jwt`) instead of opaque strings — the
 * "verifiable signed-token option": resource servers can validate offline
 * against the JWKS endpoint. Wire it into your token service:
 *
 * ```ts
 * class JwtTokenService extends MyTokenService {
 *   override generateAccessToken = createJwtAccessTokenGenerator({
 *     signingKeys, issuer: "https://auth.example.com",
 *   });
 * }
 * ```
 *
 * Your token store persists the JWT string like any access token, so
 * revocation and introspection work as with opaque tokens for readers that
 * consult the store. A resource server that verifies the JWT offline against
 * JWKS does not see a revocation and accepts the token until its `exp`.
 */
export function createJwtAccessTokenGenerator(options: {
  /** Keys the tokens are signed with (also served from JWKS). */
  signingKeys: SigningKeyProvider;
  /** The `iss` claim — must match the advertised issuer. */
  issuer: string;
  /**
   * The `aud` claim — per RFC 9068 an identifier of the resource server(s)
   * the token is intended for (e.g. `https://api.example.com`). Defaults to
   * the client id, which single-resource validators must then accept.
   * An accepted resource passed as the returned function's sixth argument
   * overrides this default, restricting the JWT to that exact target.
   */
  audience?: string;
  /**
   * Upper bound in seconds on the `exp` claim. Defaults to 3600. The claim
   * is the earlier of this and the expiry the grant passes as the fifth
   * argument — the token service's `accessTokenExpiresAt`, already clamped to
   * any refresh-family cap — so an offline verifier never accepts the token
   * past the server's own expiry. A wrapper that drops that argument falls
   * back to this lifetime alone.
   */
  lifetimeSeconds?: number;
  /** Maps a user to the `sub` claim. Defaults to the user's `id` property. */
  subjectOf?: (user: unknown) => string;
  /**
   * Extra claims for the resource owner's tokens — the same seam
   * `AuthorizationServer`'s `userClaims` option gives the id_token, so one
   * claims computation can feed both. Called only when a user is present: a
   * client-credentials token has no resource owner, so it never carries user
   * claims. The protocol claims (`iss`, `sub`, `aud`, `client_id`, `iat`,
   * `exp`, `jti`, `scope`, `act`, `cnf`) always win — a returned claim under one of those
   * names is discarded, never merged.
   * The fourth argument is the token's recorded authentication event. Return
   * its fields to emit them, without consulting a newer session. Custom token
   * service wrappers must forward the fourth `generateAccessToken` argument.
   */
  userClaims?: (
    user: unknown,
    scope?: { toString(): string } | null,
    client?: { id: string },
    authenticationContext?: AuthenticationContext,
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;
}): (
  client: { id: string },
  user: unknown,
  scope?: { toString(): string } | null,
  authenticationContext?: AuthenticationContext,
  expiresAt?: Date,
  resource?: string,
  extensions?: AccessTokenExtensions,
) => Promise<string> {
  const lifetime = options.lifetimeSeconds ?? 3600;
  const subjectOf = options.subjectOf ?? defaultSubjectOf;
  return async (
    client,
    user,
    scope,
    authenticationContext,
    expiresAt,
    resource,
    extensions,
  ) => {
    const event = user
      ? snapshotAuthenticationContext(authenticationContext)
      : undefined;
    const key = await options.signingKeys.getSigningKey();
    const now = Math.floor(Date.now() / 1000);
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
    return await signJwt(key, payload, { typ: "at+jwt" });
  };
}
