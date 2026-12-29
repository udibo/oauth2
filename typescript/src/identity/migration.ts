/**
 * Password-hash import primitives — the migration on-ramp for apps moving off
 * another auth system without forcing a password reset.
 *
 * The model is **upgrade-on-login**: keep each imported user's existing
 * (foreign-format) password hash, verify it on their first sign-in, and — on a
 * match — transparently rehash the password into this package's native format
 * ({@link PasswordIdentityService}, PBKDF2-SHA-256) and store that. The foreign
 * hash is then cleared. Users never see a reset; the migration completes one
 * login at a time. Wire it via {@link IdentityService}'s `legacyVerifiers`
 * option plus the store's `getLegacyCredential`/`clearLegacyCredential` and
 * atomic `replaceCredential` for upgrade writes.
 *
 * **Which algorithms ship built-in vs. bring-your-own (BYO).** The package's
 * hard constraint is zero new runtime dependencies — Web Crypto only. So the
 * only built-in verifier is {@link pbkdf2Verifier} (PBKDF2 is a Web Crypto
 * primitive). **bcrypt, argon2, and scrypt cannot be implemented dep-free** —
 * bcrypt and argon2 have no Web Crypto primitive, and scrypt is not exposed by
 * Web Crypto. Those are **BYO**: you implement the
 * {@link LegacyPasswordVerifier} seam with your app's own bcrypt/argon2/scrypt
 * dependency and pass it in. {@link parsePhc} is provided to parse the PHC /
 * modular-crypt strings those algorithms store, so a BYO verifier is a few
 * lines. See the migration guide for worked bcrypt/argon2 examples.
 *
 * @module
 */

import { passwordDigestsEqual } from "./_password-equal.ts";

import { decodeBase64 } from "../utils/_encoding.ts";

/**
 * A verifier for one foreign password-hash format, used during
 * upgrade-on-login. Connectors identify the formats they handle by sniffing the
 * stored hash string in {@link LegacyPasswordVerifier.canVerify}; the first
 * verifier in {@link IdentityService}'s `legacyVerifiers` list whose `canVerify`
 * returns `true` is asked to {@link LegacyPasswordVerifier.verify} the password.
 *
 * Implement this to bring your own bcrypt/argon2/scrypt verifier (using your
 * app's dependency) — the package only ships {@link pbkdf2Verifier} built-in.
 *
 * @example Bring-your-own bcrypt (app adds a `bcryptjs` dependency)
 * ```ts
 * import { compare } from "bcryptjs";
 * import type { LegacyPasswordVerifier } from "@udibo/oauth2/identity/migration";
 *
 * const MAX_BCRYPT_COST = 15;
 *
 * const bcryptVerifier: LegacyPasswordVerifier = {
 *   id: "bcrypt",
 *   canVerify: (phc) => {
 *     const cost = /^\$2[aby]?\$(\d\d)\$[./A-Za-z0-9]{53}$/.exec(phc)?.[1];
 *     return cost !== undefined && Number(cost) <= MAX_BCRYPT_COST;
 *   },
 *   verify: (password, phc) => compare(password, phc),
 * };
 * ```
 */
export interface LegacyPasswordVerifier {
  /**
   * Stable identifier for this format (e.g. `"bcrypt"`, `"argon2id"`,
   * `"pbkdf2"`). Surfaced on the `password.upgraded` audit event so you can see
   * which format a migrated user came from.
   */
  readonly id: string;
  /**
   * Cheap, synchronous sniff of whether this verifier recognizes `phc` (its
   * prefix/shape). Must not throw — return `false` for anything unrecognized or
   * malformed. Selection stops at the first verifier that returns `true`.
   */
  canVerify(phc: string): boolean;
  /**
   * Verify `password` against the stored foreign hash `phc`. Called only when
   * {@link LegacyPasswordVerifier.canVerify} returned `true`. Resolve `false`
   * on a mismatch or a malformed hash. Use a constant-time comparison.
   *
   * Throw {@link PasswordNotCheckedError} only when the password was never
   * checked and never left your process, such as a spent call budget or an
   * open circuit breaker: the sign-in is refused without counting toward the
   * account lockout. Any other throw is treated as a wrong password.
   */
  verify(password: string, phc: string): Promise<boolean>;
}

/**
 * Thrown by a {@link LegacyPasswordVerifier.verify} or an
 * `IdentityServiceOptions.resolveUnknownIdentifier` that did not check the
 * password at all, as distinct from finding it wrong.
 *
 * Throw it only when the password never left your process: a call budget is
 * spent, a circuit breaker is open, or remote checking is switched off
 * (monitor-only) so no request is made. Never send the password and then
 * throw it.
 * Once the password has been sent to another system, report that system's
 * answer, and treat a timeout or a non-answer as a wrong password, because the
 * other system may already have counted the attempt.
 *
 * `IdentityService.signIn` refuses the attempt exactly as it refuses a wrong
 * password (the same `null`, equalizing hash and `failedSignInFloorMs`), does
 * not count it toward the account lockout, and emits `sign_in.failed` with
 * reason `not_checked`. The service never logs or returns the error, but keep
 * the password out of its message anyway. The service recognizes it with
 * `instanceof`, so import it from the same copy of the package the service
 * runs from; an error from another copy is treated as a wrong password.
 *
 * @example A verifier that declines once its call budget is spent
 * ```ts
 * import {
 *   type LegacyPasswordVerifier,
 *   PasswordNotCheckedError,
 * } from "@udibo/oauth2/identity/migration";
 *
 * declare const budget: { take(): boolean };
 * declare function checkRemotely(
 *   password: string,
 *   phc: string,
 * ): Promise<boolean>;
 *
 * const remoteVerifier: LegacyPasswordVerifier = {
 *   id: "remote",
 *   canVerify: (phc) => phc.startsWith("remote$"),
 *   async verify(password, phc) {
 *     if (!budget.take()) throw new PasswordNotCheckedError("budget spent");
 *     return await checkRemotely(password, phc);
 *   },
 * };
 * ```
 */
export class PasswordNotCheckedError extends Error {
  /** Creates the error. Keep the password out of `message`. */
  constructor(message = "password not checked") {
    super(message);
    this.name = "PasswordNotCheckedError";
  }
}

/**
 * The first verifier in `verifiers` (in order) whose `canVerify` accepts `phc`,
 * or `undefined` if none do. A verifier that throws from `canVerify` is skipped
 * rather than propagated, so one misbehaving connector can't break selection.
 */
export function findLegacyVerifier(
  verifiers: readonly LegacyPasswordVerifier[],
  phc: string,
): LegacyPasswordVerifier | undefined {
  return verifiers.find((verifier) => {
    try {
      return verifier.canVerify(phc);
    } catch {
      return false;
    }
  });
}

/**
 * Verify `password` against a stored foreign hash `phc` using the first matching
 * verifier in `verifiers`. Resolves `false` when no verifier recognizes `phc` or
 * the matched verifier rejects the password or throws, except that a
 * {@link PasswordNotCheckedError} is rethrown so a password that was never
 * checked is not reported as wrong. Useful for a bulk-import
 * dry-run/validation pass; {@link IdentityService.signIn} uses the same
 * selection for upgrade-on-login.
 *
 * @throws {PasswordNotCheckedError} When the matched verifier did not check
 * the password.
 */
export async function verifyLegacyPassword(
  verifiers: readonly LegacyPasswordVerifier[],
  password: string,
  phc: string,
): Promise<boolean> {
  const verifier = findLegacyVerifier(verifiers, phc);
  if (!verifier) return false;
  try {
    return await verifier.verify(password, phc);
  } catch (error) {
    if (error instanceof PasswordNotCheckedError) throw error;
    return false;
  }
}

/**
 * A parsed PHC / modular-crypt string ({@link parsePhc}). The salt and hash
 * segments are decoded from base64 (the PHC "B64" alphabet, padding optional).
 */
export interface PhcHash {
  /** Algorithm identifier, e.g. `"argon2id"`, `"scrypt"`, `"pbkdf2-sha256"`. */
  id: string;
  /** The `v=` version field, if present (e.g. argon2's `19`). */
  version?: number;
  /** The comma-separated `k=v` parameter field, e.g. argon2's `{ m, t, p }`. */
  params: Record<string, string>;
  /** Decoded salt bytes, if a salt segment was present. */
  salt?: Uint8Array;
  /** Decoded hash/checksum bytes, if a hash segment was present. */
  hash?: Uint8Array;
}

function decodeB64(segment: string): Uint8Array {
  const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
  return decodeBase64(padded);
}

/**
 * Parse a PHC / modular-crypt string (`$id[$v=n][$k=v,...]$salt$hash`) into its
 * parts. Returns `null` for anything that isn't a `$`-led PHC string, or whose
 * salt or hash segment is not valid base64 (padding optional). This is the parsing helper for
 * writing a bring-your-own argon2/scrypt {@link LegacyPasswordVerifier}: parse
 * the stored string, feed `params`/`salt`/`hash` to your KDF dependency, and
 * constant-time compare.
 *
 * @example
 * ```ts
 * const parsed = parsePhc("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA");
 * parsed?.id;            // "argon2id"
 * parsed?.version;       // 19
 * parsed?.params.m;      // "65536"
 * ```
 */
export function parsePhc(phc: string): PhcHash | null {
  if (typeof phc !== "string" || !phc.startsWith("$")) return null;
  const fields = phc.split("$").slice(1);
  if (fields.length === 0 || fields[0] === "") return null;
  const id = fields[0];
  let version: number | undefined;
  const params: Record<string, string> = {};
  const rest = fields.slice(1);
  let index = 0;
  if (rest[index]?.startsWith("v=")) {
    version = Number(rest[index].slice(2));
    index++;
  }
  if (rest[index] && rest[index].includes("=")) {
    for (const pair of rest[index].split(",")) {
      const eq = pair.indexOf("=");
      if (eq === -1) continue;
      params[pair.slice(0, eq)] = pair.slice(eq + 1);
    }
    index++;
  }
  const saltSegment = rest[index++];
  const hashSegment = rest[index];
  const result: PhcHash = { id, params };
  if (version !== undefined) result.version = version;
  try {
    if (saltSegment) result.salt = decodeB64(saltSegment);
    if (hashSegment) result.hash = decodeB64(hashSegment);
  } catch {
    return null;
  }
  return result;
}

/** Options for {@link pbkdf2Verifier}. */
export interface Pbkdf2VerifierOptions {
  /** Verifier id surfaced on the `password.upgraded` event. Defaults to `"pbkdf2"`. */
  id?: string;
}

const PBKDF2_DIGEST: Record<string, string> = {
  sha1: "SHA-1",
  sha256: "SHA-256",
  sha512: "SHA-512",
};

function pbkdf2Digest(name: string): string | undefined {
  return Object.hasOwn(PBKDF2_DIGEST, name) ? PBKDF2_DIGEST[name] : undefined;
}

const PBKDF2_DIGEST_BYTES: Record<string, number> = {
  "SHA-1": 20,
  "SHA-256": 32,
  "SHA-512": 64,
};

const PBKDF2_ITERATION_COST: Record<string, number> = {
  "SHA-1": 1,
  "SHA-256": 1,
  "SHA-512": 2,
};

interface Pbkdf2Parsed {
  digest: string;
  iterations: number;
  salt: Uint8Array;
  expected: Uint8Array;
}

const encoder = new TextEncoder();

// A 0-byte checksum would compare empty-to-empty and match any password.
const MIN_HASH_BYTES = 16;
const MAX_HASH_BYTES = 64;
const MAX_SALT_BYTES = 1024;
const MAX_ENCODED_LENGTH = 2048;
const MAX_PBKDF2_COST = 2_000_000;

function parseDjango(phc: string): Pbkdf2Parsed | null {
  const parts = phc.split("$");
  if (parts.length !== 4) return null;
  const [algorithm, iterationsRaw, salt, hashB64] = parts;
  const digestName = algorithm.slice("pbkdf2_".length);
  const digest = pbkdf2Digest(digestName);
  if (!digest) return null;
  const iterations = Number(iterationsRaw);
  if (!Number.isInteger(iterations) || iterations < 1) return null;
  try {
    return {
      digest,
      iterations,
      salt: encoder.encode(salt),
      expected: decodeBase64(hashB64),
    };
  } catch {
    return null;
  }
}

function parsePhcPbkdf2(phc: string): Pbkdf2Parsed | null {
  const parsed = parsePhc(phc);
  if (!parsed || !parsed.salt || !parsed.hash) return null;
  const digestName = parsed.id.slice("pbkdf2-".length);
  const digest = pbkdf2Digest(digestName);
  if (!digest) return null;
  const iterations = Number(parsed.params.i ?? parsed.params.rounds);
  if (!Number.isInteger(iterations) || iterations < 1) return null;
  return { digest, iterations, salt: parsed.salt, expected: parsed.hash };
}

const PASSLIB_PBKDF2 =
  /^\$pbkdf2(?:-(sha1|sha256|sha512))?\$([1-9]\d{0,9})\$([./A-Za-z\d]+)\$([./A-Za-z\d]+)$/;

function parsePasslibPbkdf2(match: RegExpExecArray): Pbkdf2Parsed | null {
  const [, digestName = "sha1", rounds, salt, checksum] = match;
  try {
    return {
      digest: PBKDF2_DIGEST[digestName],
      iterations: Number(rounds),
      salt: decodeB64(salt.replaceAll(".", "+")),
      expected: decodeB64(checksum.replaceAll(".", "+")),
    };
  } catch {
    return null;
  }
}

function parsePbkdf2(phc: string): Pbkdf2Parsed | null {
  if (phc.length > MAX_ENCODED_LENGTH) return null;
  const passlib = PASSLIB_PBKDF2.exec(phc);
  const parsed = phc.startsWith("pbkdf2_")
    ? parseDjango(phc)
    : passlib
      ? parsePasslibPbkdf2(passlib)
      : phc.startsWith("$pbkdf2-")
        ? parsePhcPbkdf2(phc)
        : null;
  if (!parsed) return null;
  if (parsed.expected.length < MIN_HASH_BYTES) return null;
  if (parsed.expected.length > MAX_HASH_BYTES) return null;
  if (parsed.salt.length > MAX_SALT_BYTES) return null;
  const blocks = Math.ceil(
    parsed.expected.length / PBKDF2_DIGEST_BYTES[parsed.digest],
  );
  const cost =
    parsed.iterations * blocks * PBKDF2_ITERATION_COST[parsed.digest];
  if (cost > MAX_PBKDF2_COST) return null;
  return parsed;
}

/**
 * Built-in {@link LegacyPasswordVerifier} for PBKDF2 hashes — the only family
 * this package can verify dep-free (PBKDF2 is a Web Crypto primitive). Handles
 * three common encodings, auto-detected:
 *
 * - **Django** — `pbkdf2_<digest>$<iterations>$<salt>$<base64 hash>`, where the
 *   salt is used as raw UTF-8 bytes and the hash is standard base64. This is
 *   Django's `PBKDF2PasswordHasher` output.
 * - **PHC** — `$pbkdf2-<digest>$i=<iterations>$<base64 salt>$<base64 hash>`
 *   (`rounds=` is accepted in place of `i=`), with base64 (padding optional)
 *   salt and hash.
 * - **passlib** — `$pbkdf2-<digest>$<iterations>$<salt>$<hash>`, or
 *   `$pbkdf2$…` for SHA-1, with salt and hash in passlib's base64, which
 *   writes `.` for `+` and no padding.
 *
 * `<digest>` is one of `sha1`, `sha256`, `sha512`. The derived-key length is
 * taken from the stored hash. Comparison is constant-time. On a match,
 * {@link IdentityService} rehashes into its native PBKDF2 format and clears the
 * imported hash.
 *
 * A hash outside the accepted bounds is declined rather than verified —
 * `canVerify` returns `false` and `verify` resolves `false`, which reads to your
 * app as a wrong password. Declined are a checksum shorter than 16 or longer
 * than 64 bytes, a salt longer than 1,024 bytes, a stored string longer than
 * 2,048 characters, and a hash whose iterations times the number of
 * digest-sized blocks in its checksum exceeds 2,000,000, counting a SHA-512
 * iteration as two. A checksum the length of its digest therefore allows up to
 * 2,000,000 SHA-1 or SHA-256 iterations (Django 6.0 stores 1,200,000) or
 * 1,000,000 SHA-512 iterations; a longer checksum costs proportionally more
 * and is allowed proportionally fewer. Truncate a longer stored checksum to
 * the digest length before import: a PBKDF2 output's prefix is the shorter
 * derive.
 *
 * @example
 * ```ts
 * import { IdentityService } from "@udibo/oauth2/identity";
 * import { pbkdf2Verifier } from "@udibo/oauth2/identity/migration";
 *
 * const identity = new IdentityService({
 *   users: store, // implements getLegacyCredential/clearLegacyCredential
 *   legacyVerifiers: [pbkdf2Verifier()],
 * });
 * ```
 */
export function pbkdf2Verifier(
  options: Pbkdf2VerifierOptions = {},
): LegacyPasswordVerifier {
  const id = options.id ?? "pbkdf2";
  return {
    id,
    canVerify(phc: string): boolean {
      return parsePbkdf2(phc) !== null;
    },
    async verify(password: string, phc: string): Promise<boolean> {
      const parsed = parsePbkdf2(phc);
      if (!parsed) return false;
      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"],
      );
      const bits = await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: new Uint8Array(parsed.salt),
          iterations: parsed.iterations,
          hash: parsed.digest,
        },
        key,
        parsed.expected.length * 8,
      );
      const derived = new Uint8Array(bits);
      if (derived.length !== parsed.expected.length) return false;
      return await passwordDigestsEqual(derived, parsed.expected);
    },
  };
}
