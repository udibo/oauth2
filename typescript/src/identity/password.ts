/**
 * Password hashing primitive for the identity self-service layer.
 *
 * The built-in algorithm is PBKDF2-SHA-256 at {@link DEFAULT_PBKDF2_ITERATIONS}
 * iterations, with a constant-time comparison of the derived digest. Use
 * {@link PasswordIdentityService.mixed} to deploy both readers before switching writers.
 *
 * **Storage is yours.** Persist the whole {@link PasswordCredential} — including
 * its `params` — on your user record and pass it back to
 * {@link PasswordIdentityService.verify}. The package owns the crypto, not the
 * database (the same thin-seam philosophy as `SessionStore`).
 *
 * @module
 */

import type { argon2 } from "node:crypto";

import { passwordDigestsEqual } from "./_password-equal.ts";

import { encodeHex } from "../utils/_encoding.ts";

/**
 * Generates a cryptographically random salt for password hashing.
 *
 * @param length The number of bytes of randomness
 * @returns The hex-encoded salt, twice `length` characters long
 */
export function generateSalt(length = 16): string {
  const salt = new Uint8Array(length);
  crypto.getRandomValues(salt);
  return encodeHex(salt);
}

const encoder = new TextEncoder();
const PBKDF2_EQUALIZATION_SALT = "00000000000000000000000000000000";

/**
 * The PBKDF2-SHA-256 iteration count new credentials are minted at, matching
 * current OWASP guidance. Raise it with `new PasswordIdentityService({
 * iterations })` as hardware improves; stored credentials record what they were
 * hashed with, so raising it only triggers a rehash on the owner's next sign-in.
 */
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;

/**
 * The iteration count a {@link PasswordCredential} with no `params` is assumed
 * to have been hashed at. Such credentials keep verifying against this, and
 * {@link PasswordIdentityService.needsRehash} reports them as due for an
 * upgrade whenever the service mints at a higher count.
 */
export const LEGACY_PBKDF2_ITERATIONS = 100_000;

/** The algorithm identifier {@link PasswordIdentityService} records and accepts. */
export const PBKDF2_SHA256 = "pbkdf2-sha256";

/**
 * The work factor a stored credential was produced with, so a credential is
 * self-describing and a later default change can tell old hashes from new.
 */
export interface PasswordHashParams {
  /** Algorithm identifier, such as {@link PBKDF2_SHA256} or argon2id. */
  algorithm: string;
  /** Iteration count or number of passes. */
  iterations: number;
  /** Algorithm-specific settings preserved verbatim. Argon2id uses v, m (KiB) and p in that order. */
  settings?: string | null;
}

/**
 * A stored password credential: the hash, the salt it used, and the work
 * factor behind it.
 *
 * Persist all three fields. A credential with no `params` is interpreted as
 * PBKDF2-SHA-256 at {@link LEGACY_PBKDF2_ITERATIONS}.
 */
export interface PasswordCredential {
  /** Lowercase hexadecimal digest. */
  hash: string;
  /** Hex-encoded random salt. */
  salt: string;
  /** Algorithm and work factor used; absent means the legacy default. */
  params?: PasswordHashParams;
}

/**
 * The password-hasher seam. {@link PasswordIdentityService} is the built-in
 * PBKDF2 implementation. Use its mixed factory for Argon2id, or implement this for scrypt or
 * a hardware-backed hasher, and pass it as `IdentityService`'s `passwords`
 * option.
 *
 * The identity flows call `needsRehash` after a password verifies and, when it
 * returns `true`, re-hash the just-verified password and persist it through
 * the user store's `replaceCredential`.
 */
export interface PasswordHasher {
  /** Hashes a new password into a credential to store. */
  hash(password: string): Promise<PasswordCredential>;
  /**
   * Whether `password` matches the stored credential. Compare in constant time;
   * resolve `false` rather than throw for a credential you cannot verify.
   */
  verify(password: string, credential: PasswordCredential): Promise<boolean>;
  /**
   * Whether a stored credential is weaker than what this hasher mints today.
   * Only consulted for a credential that has just verified. Return `false`
   * to opt out of rehash-on-sign-in.
   */
  needsRehash(credential: PasswordCredential): boolean;
}

/**
 * Hashes a password with salt using PBKDF2-SHA-256.
 *
 * Pass the same `iterations` to {@link verifyPassword} that you hashed with —
 * a mismatch simply fails to verify. Prefer {@link PasswordIdentityService},
 * which records the work factor on the credential so you never have to track it.
 *
 * @param password The password to hash
 * @param salt The salt to use, from {@link generateSalt}
 * @param iterations PBKDF2 iterations; defaults to {@link DEFAULT_PBKDF2_ITERATIONS}
 * @returns The hex-encoded 256-bit digest
 */
export async function hashPassword(
  password: string,
  salt: string,
  iterations: number = DEFAULT_PBKDF2_ITERATIONS,
): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits", "deriveKey"],
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: encoder.encode(salt),
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    256,
  );
  return encodeHex(new Uint8Array(derivedBits, 0, 32));
}

/**
 * Verifies a password against a stored hash, comparing the digests in constant
 * time.
 *
 * @param password The password to verify
 * @param salt The salt used for the hash
 * @param hash The stored hash to compare against
 * @param iterations The iterations the stored hash was derived with; defaults to {@link DEFAULT_PBKDF2_ITERATIONS}
 * @returns Whether the password reproduces the stored hash
 */
export async function verifyPassword(
  password: string,
  salt: string,
  hash: string,
  iterations: number = DEFAULT_PBKDF2_ITERATIONS,
): Promise<boolean> {
  const computedHash = await hashPassword(password, salt, iterations);
  // Both are fixed-width hex digests, so length carries no secret.
  if (computedHash.length !== hash.length) return false;
  const computedBytes = encoder.encode(computedHash);
  const expectedBytes = encoder.encode(hash);
  if (computedBytes.byteLength !== expectedBytes.byteLength) return false;
  return await passwordDigestsEqual(computedBytes, expectedBytes);
}

/** Options for {@link PasswordIdentityService}. */
export interface PasswordIdentityServiceOptions {
  /**
   * PBKDF2 iterations new credentials are minted at. Defaults to
   * {@link DEFAULT_PBKDF2_ITERATIONS}. Raising it costs login latency (roughly
   * linear) and makes every older credential report `needsRehash`.
   */
  iterations?: number;
}

/**
 * Hashes and verifies passwords (PBKDF2-SHA-256, constant-time digest
 * comparison). Construct once and reuse.
 *
 * Verification reads the work factor off the credential, so credentials minted
 * under an older default keep verifying; {@link needsRehash} tells you when one
 * is due for an upgrade (`IdentityService` does this for you on sign-in).
 *
 * @example
 * ```ts
 * import {
 *   type IdentityUserStore,
 *   PasswordIdentityService,
 * } from "@udibo/oauth2/identity";
 *
 * interface User { id: string }
 *
 * declare const store: IdentityUserStore<User>;
 * declare const userId: string;
 *
 * const passwords = new PasswordIdentityService();
 * const credential = await passwords.hash("hunter2");   // { hash, salt, params }
 * // …store credential on the user…
 * const ok = await passwords.verify("hunter2", credential);
 * if (ok && passwords.needsRehash(credential)) {
 *   await store.setCredential(userId, await passwords.hash("hunter2"));
 * }
 * ```
 */
export class PasswordIdentityService implements PasswordHasher {
  /**
   * Create a Node 24.7+ Argon2id hasher. Use one instance across requests.
   * New hashes use version 19, 32 MiB, two passes and one lane.
   */
  static argon2id(): PasswordHasher {
    return createArgon2idHasher();
  }

  /**
   * Read both native formats and write one. Deploy the default reader before
   * choosing Argon2id. The PBKDF2 iterations must cover all existing records.
   */
  static mixed(
    options: {
      write?: "argon2id" | typeof PBKDF2_SHA256;
      migrateFromArgon2id?: boolean;
      iterations?: number;
    } = {},
  ): PasswordHasher {
    const { write = PBKDF2_SHA256, migrateFromArgon2id = false } = options;
    if (
      (write !== PBKDF2_SHA256 && write !== "argon2id") ||
      typeof migrateFromArgon2id !== "boolean" ||
      (write === "argon2id" && migrateFromArgon2id)
    ) {
      throw new TypeError("Invalid password migration direction");
    }
    const pbkdf2 = new PasswordIdentityService(options);
    if (pbkdf2.iterations > 10_000_000)
      throw new RangeError("Mixed PBKDF2 budget exceeds 10,000,000 iterations");
    const argon = createArgon2idHasher();
    const writer = write === "argon2id" ? argon : pbkdf2;
    const slots = new PasswordSlots();
    // IdentityService uses hash for unknown accounts. Both operations run
    // the same complete schedule, even if the stored record is unusable.
    function work(password: string, row?: PasswordCredential) {
      return slots.run(async () => {
        const p = row?.params;
        const cost = p ? p.iterations : LEGACY_PBKDF2_ITERATIONS;
        const usePB =
          row &&
          (!p ||
            (p.algorithm === PBKDF2_SHA256 &&
              (p.settings === null || p.settings === undefined))) &&
          Number.isSafeInteger(cost) &&
          cost >= 1 &&
          cost <= pbkdf2.iterations &&
          typeof row.salt === "string" &&
          typeof row.hash === "string";
        const [pb, a] = await Promise.all([
          usePB ? pbkdf2.verify(password, row) : pbkdf2.hash(password),
          argon.mixedWork(password, row),
        ]);
        return { pb, a };
      });
    }
    return {
      async hash(password) {
        const { pb, a } = await work(password);
        if (typeof pb === "boolean") throw new Error("Missing password hash");
        return write === "argon2id" ? a.credential : pb;
      },
      async verify(password, credential) {
        const { pb, a } = await work(password, credential);
        return pb === true || a.verified;
      },
      needsRehash(credential) {
        const algorithm = credential.params?.algorithm ?? PBKDF2_SHA256;
        if (algorithm === write) return writer.needsRehash(credential);
        return (
          algorithm === PBKDF2_SHA256 ||
          (algorithm === "argon2id" && migrateFromArgon2id)
        );
      },
    };
  }

  readonly #slots = new PasswordSlots();
  readonly #iterations: number;

  /** Applies the iteration default; construct with no arguments for it. */
  constructor(options: PasswordIdentityServiceOptions = {}) {
    this.#iterations = options.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
    if (
      !Number.isSafeInteger(this.#iterations) ||
      this.#iterations < 1 ||
      this.#iterations > 0x7fffffff
    )
      throw new RangeError("Invalid PBKDF2 iterations");
  }

  /** The PBKDF2 iteration count this instance mints new credentials at. */
  get iterations(): number {
    return this.#iterations;
  }

  /** Hashes a new password and spends the same two-derivation budget as verification. */
  async hash(password: string): Promise<PasswordCredential> {
    const salt = generateSalt();
    const hash = await this.#slots.run(async () => {
      const digest = await hashPassword(password, salt, this.#iterations);
      await this.#spendRemainingWork(password, this.#iterations);
      return digest;
    });
    return {
      salt,
      hash,
      params: { algorithm: PBKDF2_SHA256, iterations: this.#iterations },
    };
  }

  /**
   * Verifies a password against a stored credential at the credential's own
   * recorded work factor, comparing digests in constant time. Resolves `false`
   * for a credential recorded under an algorithm this service does not
   * implement. A second derivation fills lower work factors to the current
   * policy budget without changing the stored-factor comparison.
   */
  async verify(
    password: string,
    credential: PasswordCredential,
  ): Promise<boolean> {
    return await this.#slots.run(async () => {
      const params = credential.params;
      const iterations = params?.iterations ?? LEGACY_PBKDF2_ITERATIONS;
      if (
        params &&
        (params.algorithm !== PBKDF2_SHA256 ||
          (params.settings !== undefined && params.settings !== null) ||
          !Number.isSafeInteger(iterations) ||
          iterations < 1 ||
          iterations > Math.max(10_000_000, this.#iterations))
      ) {
        await this.#spendRemainingWork(password, 0);
        return false;
      }
      const verified = await verifyPassword(
        password,
        credential.salt,
        credential.hash,
        iterations,
      );
      await this.#spendRemainingWork(password, iterations);
      return verified;
    });
  }

  async #spendRemainingWork(
    password: string,
    completedIterations: number,
  ): Promise<void> {
    const remainingIterations =
      completedIterations <= 0
        ? this.#iterations
        : completedIterations > this.#iterations
          ? 0
          : this.#iterations - completedIterations + 1;
    if (remainingIterations <= 0) return;
    await hashPassword(password, PBKDF2_EQUALIZATION_SALT, remainingIterations);
  }

  /**
   * Whether the credential was produced with a weaker configuration than this
   * service mints today — call it after a successful {@link verify} and, when
   * `true`, re-hash the verified password and persist the new credential.
   */
  needsRehash(credential: PasswordCredential): boolean {
    const params = credential.params;
    if (!params) return LEGACY_PBKDF2_ITERATIONS < this.#iterations;
    return (
      params.algorithm !== PBKDF2_SHA256 ||
      (params.iterations ?? LEGACY_PBKDF2_ITERATIONS) < this.#iterations
    );
  }
}

class PasswordSlots {
  #active = 0;
  readonly #waiting: (() => void)[] = [];

  async run<T>(work: () => Promise<T>): Promise<T> {
    if (this.#active < 2) this.#active++;
    else await new Promise<void>((resolve) => this.#waiting.push(resolve));
    try {
      return await work();
    } finally {
      const next = this.#waiting.shift();
      if (next) next();
      else this.#active--;
    }
  }
}

const ARGON_SETTINGS = "v=19,m=32768,p=1";

function createArgon2idHasher(): Argon2idPasswordHasher {
  const derive = globalThis.process?.getBuiltinModule?.("node:crypto")?.argon2;
  if (typeof derive !== "function")
    throw new Error("Argon2id requires Node 24.7 or later");
  return new Argon2idPasswordHasher(derive);
}

class Argon2idPasswordHasher implements PasswordHasher {
  readonly #slots = new PasswordSlots();

  readonly #argon2: typeof argon2;
  constructor(derive: typeof argon2) {
    this.#argon2 = derive;
  }

  async #derive(
    password: string,
    salt: string,
    memory: number,
  ): Promise<string> {
    return await this.#slots.run(async () => {
      const nonce = new Uint8Array(16);
      for (let i = 0; i < nonce.length; i++)
        nonce[i] = Number.parseInt(salt.slice(i * 2, i * 2 + 2), 16);
      return await new Promise<string>((resolve, reject) => {
        this.#argon2(
          "argon2id",
          {
            message: encoder.encode(password),
            nonce,
            memory,
            passes: 2,
            parallelism: 1,
            tagLength: 32,
          },
          (error, digest) =>
            error ? reject(error) : resolve(encodeHex(digest)),
        );
      });
    });
  }

  async mixedWork(password: string, row?: PasswordCredential) {
    const valid =
      row?.params?.algorithm === "argon2id" &&
      row.params.iterations === 2 &&
      typeof row.salt === "string" &&
      /^[a-f0-9]{32}$/.test(row.salt) &&
      typeof row.hash === "string" &&
      /^[a-f0-9]{64}$/.test(row.hash);
    const salt = valid ? row.salt : generateSalt();
    const expected = encoder.encode(valid ? row.hash : "0".repeat(64));
    let verified = false;
    let hash = "";
    for (const memory of [19456, 32768, 65536]) {
      const digest = await this.#derive(password, salt, memory);
      const matches = await passwordDigestsEqual(
        encoder.encode(digest),
        expected,
      );
      if (valid && row.params?.settings === `v=19,m=${memory},p=1`)
        verified = matches;
      if (memory === 32768) hash = digest;
    }
    return {
      verified,
      credential: {
        hash,
        salt,
        params: {
          algorithm: "argon2id",
          iterations: 2,
          settings: ARGON_SETTINGS,
        },
      },
    };
  }

  async hash(password: string): Promise<PasswordCredential> {
    const salt = generateSalt();
    return {
      hash: await this.#derive(password, salt, 32768),
      salt,
      params: {
        algorithm: "argon2id",
        iterations: 2,
        settings: ARGON_SETTINGS,
      },
    };
  }

  async verify(
    password: string,
    credential: PasswordCredential,
  ): Promise<boolean> {
    const { params, hash, salt } = credential;
    const memory =
      params?.settings === ARGON_SETTINGS
        ? 32768
        : params?.settings === "v=19,m=19456,p=1"
          ? 19456
          : params?.settings === "v=19,m=65536,p=1"
            ? 65536
            : 0;
    if (
      params?.algorithm !== "argon2id" ||
      params.iterations !== 2 ||
      !memory ||
      typeof salt !== "string" ||
      !/^[a-f0-9]{32}$/.test(salt) ||
      typeof hash !== "string" ||
      !/^[a-f0-9]{64}$/.test(hash)
    ) {
      await this.hash(password);
      return false;
    }
    const actual = await this.#derive(password, salt, memory);
    return await passwordDigestsEqual(
      encoder.encode(actual),
      encoder.encode(hash),
    );
  }

  needsRehash(credential: PasswordCredential): boolean {
    return credential.params?.settings === "v=19,m=19456,p=1";
  }
}
