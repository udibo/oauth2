/**
 * One token-flow primitive for the single-use, expiring links an identity layer
 * needs — email verification, password reset, account unlock, and sign-in
 * links share the same mechanics: mint a 32-byte random token, store only its
 * SHA-256 hash, hand the raw token to the app to deliver, then validate /
 * single-use-consume it later.
 *
 * Storage is an app-owned {@link TokenFlowStore} (a
 * {@link MemoryTokenFlowStore} ships for dev/tests); the package owns the
 * lifecycle, not the database.
 *
 * @module
 */

import { rejectLegacyTime } from "../utils/_time-options.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
import { sha256Hash } from "../server/utils/hash.ts";
import { randomToken } from "../utils/crypto.ts";
import {
  isSecretPlaceholder,
  Secret,
  type SecretInput,
} from "../models/secret.ts";

function presentedText(token: SecretInput): string | undefined {
  const text = Secret.is(token) ? token.expose() : token;
  return typeof text !== "string" || isSecretPlaceholder(text)
    ? undefined
    : text;
}

/** Common token purposes. `purpose` is a free string; these are conventions. */
export const TokenPurpose = {
  EmailVerification: "email-verification",
  PasswordReset: "password-reset",
  AccountUnlock: "account-unlock",
  SignIn: "signin",
} as const;

/**
 * A stored token record. Holds the token's **hash**, never the raw token — a
 * leaked record (or log line) can't be replayed as a working link.
 */
export interface TokenFlowRecord {
  /** sha256-hex of the raw token; the storage key and at-rest form. */
  tokenHash: string;
  /** What the token authorizes (e.g. {@link TokenPurpose.PasswordReset}). */
  purpose: string;
  /** The subject the token acts on (typically a user id). */
  subject: string;
  /**
   * Optional extra payload (e.g. the email being verified, a sign-in link's
   * browser binding). A store must persist the whole object, every key
   * included: identity flows enforce checks against keys beyond `email`.
   */
  data?: Record<string, unknown>;
  /** Expiry, epoch ms. */
  expiresAtMs: number;
  /** When consumed (epoch ms), or `undefined` while still usable. */
  consumedAtMs?: number;
  /** Created, epoch ms. */
  createdAtMs: number;
}

/** App-owned persistence for {@link TokenFlowService}, keyed by `tokenHash`. */
export interface TokenFlowStore {
  /** Persist a new record. */
  save(record: TokenFlowRecord): Promise<void>;
  /**
   * Look up a record by token hash, or `null` when no record was ever stored
   * under it.
   *
   * Return the record **whatever its state** — expired and already-consumed
   * records included. {@link TokenFlowService.inspect} classifies them
   * (`expired` vs `consumed` vs `invalid`) after this read, so a store that
   * filters them out in SQL (`... AND consumed_at IS NULL AND expires_at >
   * now()`) collapses both into `invalid` and costs the caller the message it
   * would otherwise show.
   */
  get(tokenHash: string): Promise<TokenFlowRecord | null>;
  /**
   * Atomically claim a record as consumed (single-use): stamp `consumedAtMs` and
   * return `true` only when the record existed and was still unconsumed
   * (`UPDATE … SET consumed_at = $now WHERE token_hash = $hash AND consumed_at
   * IS NULL`, checking the row count). Return `false` without changing anything
   * otherwise.
   *
   * This **must** be a conditional write, not a read-then-write.
   * {@link TokenFlowService.consume} reads the record before calling this and
   * treats a `false` as "someone else got it", which is the only thing making a
   * link single-use under concurrent redemption — an unconditional overwrite
   * that always reports success lets two requests racing one link both proceed.
   */
  markConsumed(tokenHash: string, consumedAt: number): Promise<boolean>;
  /**
   * Delete every still-pending token for a `(purpose, subject)` — e.g.
   * invalidate outstanding reset links once one succeeds, or when a new one is
   * issued.
   *
   * Delete the **pending** records only. Leaving the consumed ones keeps
   * {@link TokenFlowService.inspect} able to answer `consumed` for a token that
   * really was used, instead of the generic `invalid`.
   */
  deleteBySubject(purpose: string, subject: string): Promise<void>;
  /**
   * Delete every still-pending record for `(record.purpose,
   * record.subject)` and save `record`, as one atomic step. Concurrent calls
   * for one pair must leave exactly one of their records pending, so serialize
   * them on the pair (a row lock or advisory lock taken before the delete, or
   * a unique index on pending rows): two transactions that each delete and
   * then insert under read committed both leave their row behind. Keep
   * consumed records, as {@link TokenFlowStore.deleteBySubject} does.
   *
   * {@link TokenFlowService.create} calls it for `invalidateExisting`.
   */
  replacePending(record: TokenFlowRecord): Promise<void>;
}

/** Options for {@link TokenFlowService.create}. */
export interface CreateTokenOptions {
  /** What the token authorizes (e.g. {@link TokenPurpose.PasswordReset}). */
  purpose: string;
  /** The subject the token acts on (typically a user id). */
  subject: string;
  /** Optional extra payload to carry on the record (e.g. the email being verified). */
  data?: Record<string, unknown>;
  /** Lifetime in milliseconds. */
  ttlMs: number;
  /**
   * Invalidate any existing pending tokens for this `(purpose, subject)`,
   * atomically with saving the new one through
   * {@link TokenFlowStore.replacePending}. Defaults to `false`.
   */
  invalidateExisting?: boolean;
}

/** The raw token to deliver, available only at creation time. */
export interface CreatedToken {
  /**
   * The raw token — send it to the user; it is never stored or recoverable.
   * Call `token.expose()` for its text.
   */
  token: Secret;
  /** When the token expires, epoch ms. */
  expiresAtMs: number;
}

/** The result of validating/consuming a token. */
export interface ResolvedToken {
  /** The subject the token acts on (typically a user id). */
  subject: string;
  /** The extra payload supplied at creation, if any. */
  data?: Record<string, unknown>;
}

/**
 * The detailed outcome of {@link TokenFlowService.inspect}. Unlike the
 * `null`-returning {@link TokenFlowService.validate}/{@link TokenFlowService.consume},
 * this distinguishes **why** a token failed — so a verify/reset UI can say
 * "this link has expired, request a new one" vs. a generic error. (A 32-byte
 * random token isn't enumerable, so reporting `expired` vs `invalid` for the
 * token is not a meaningful leak — distinct from email enumeration.)
 */
export type TokenStatus =
  | { status: "valid"; subject: string; data?: Record<string, unknown> }
  | { status: "invalid" }
  | { status: "expired" }
  | { status: "consumed" };

/** Options for {@link TokenFlowService}. */
export interface TokenFlowServiceOptions {
  /** The app-owned store that persists the token records. */
  store: TokenFlowStore;
  /** Time source for expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * Issues, validates, and single-use-consumes purpose-scoped tokens.
 *
 * @example
 * ```ts
 * const tokens = new TokenFlowService({ store });
 * const { token } = await tokens.create({
 *   purpose: TokenPurpose.PasswordReset, subject: user.id, ttlMs: 3_600_000,
 * });
 * // …email a link containing `token`…
 * const resolved = await tokens.consume(TokenPurpose.PasswordReset, token);
 * if (resolved) await resetPassword(resolved.subject, newPassword);
 * ```
 */
export class TokenFlowService {
  readonly #store: TokenFlowStore;
  readonly #clock: Clock;

  /**
   * Wraps the app-owned {@linkcode TokenFlowStore} in `options.store`, which
   * persists the token records. `options.clock` defaults to
   * {@linkcode systemClock}.
   */
  constructor(options: TokenFlowServiceOptions) {
    this.#store = options.store;
    this.#clock = options.clock ?? systemClock;
  }

  /**
   * Drop every pending token for a `(purpose, subject)` without redeeming one —
   * e.g. voiding outstanding sign-in links when the user resets their password,
   * so a link an attacker already has stops working.
   * A store that throws propagates the error.
   */
  async invalidate(purpose: string, subject: string): Promise<void> {
    await this.#store.deleteBySubject(purpose, subject);
  }

  /** Mint a token; stores its hash and returns the raw token (once). */
  async create(opts: CreateTokenOptions): Promise<CreatedToken> {
    const token = randomToken();
    const now = this.#clock.now();
    const expiresAt = now + opts.ttlMs;
    const record: TokenFlowRecord = {
      tokenHash: await sha256Hash(token),
      purpose: opts.purpose,
      subject: opts.subject,
      data: opts.data,
      expiresAtMs: expiresAt,
      createdAtMs: now,
    };
    if (opts.invalidateExisting) {
      await this.#store.replacePending(record);
    } else {
      await this.#store.save(record);
    }
    return { token: new Secret(token), expiresAtMs: expiresAt };
  }

  /**
   * Validate a token **without** consuming it (e.g. to render a reset form
   * before the user submits). Returns the subject/data, or `null` if the token
   * is unknown, wrong-purpose, expired, or already consumed — never reveals which.
   */
  async validate(
    purpose: string,
    token: SecretInput,
  ): Promise<ResolvedToken | null> {
    const status = await this.inspect(purpose, token);
    return status.status === "valid"
      ? { subject: status.subject, data: status.data }
      : null;
  }

  /**
   * Validate **and** consume a token (single-use). Returns the subject/data, or
   * `null` (see {@link validate} for the failure cases). A second `consume` of
   * the same token returns `null` — including when the second one races the
   * first, since only the caller whose {@link TokenFlowStore.markConsumed}
   * claimed the record is handed the token.
   */
  async consume(
    purpose: string,
    token: SecretInput,
  ): Promise<ResolvedToken | null> {
    const text = presentedText(token);
    if (text === undefined) return null;
    const tokenHash = await sha256Hash(text);
    const status = this.#statusOf(await this.#store.get(tokenHash), purpose);
    if (status.status !== "valid") return null;
    if (!(await this.#store.markConsumed(tokenHash, this.#clock.now())))
      return null;
    return { subject: status.subject, data: status.data };
  }

  /**
   * Inspect a token **without** consuming it, reporting the detailed
   * {@link TokenStatus} — `valid` (with subject/data), `invalid` (unknown or
   * wrong-purpose), `expired`, or `consumed`. Use this when the UI needs to tell
   * "expired" apart from "invalid" (e.g. an email-verification page that offers
   * to resend). {@link validate} is the `null`-returning shorthand.
   */
  async inspect(purpose: string, token: SecretInput): Promise<TokenStatus> {
    const text = presentedText(token);
    if (text === undefined) return { status: "invalid" };
    return this.#statusOf(
      await this.#store.get(await sha256Hash(text)),
      purpose,
    );
  }

  #statusOf(record: TokenFlowRecord | null, purpose: string): TokenStatus {
    if (!record || record.purpose !== purpose) return { status: "invalid" };
    rejectLegacyTime(record, "expiresAt", "Ms");
    if (!Number.isFinite(record.expiresAtMs))
      throw new TypeError("Expected finite expiresAtMs");
    rejectLegacyTime(record, "consumedAt", "Ms");
    if (record.consumedAtMs !== undefined) return { status: "consumed" };
    if (record.expiresAtMs <= this.#clock.now()) return { status: "expired" };
    return { status: "valid", subject: record.subject, data: record.data };
  }
}

/**
 * In-memory {@link TokenFlowStore} for development and tests. Records are lost
 * on restart; back the contract with a database for production.
 *
 * Nothing is reclaimed: a consumed record is kept so
 * {@link TokenFlowService.inspect} can still answer `consumed`, and no sweep
 * ever removes it, so the map grows by one entry per token minted. That is
 * fine for a fixture and wrong in a database-backed port — give the rows a TTL
 * or a purge job that drops records already past `expiresAtMs`. Purge only
 * records that are *also* consumed: dropping an expired-but-unconsumed record
 * collapses `expired` into `invalid` and loses the distinction `inspect`
 * reports.
 */
export class MemoryTokenFlowStore implements TokenFlowStore {
  #byHash = new Map<string, TokenFlowRecord>();

  /** Persist a record, keyed by its token hash. */
  save(record: TokenFlowRecord): Promise<void> {
    this.#byHash.set(record.tokenHash, record);
    return Promise.resolve();
  }

  /** Return the record for a token hash, or `null` if none is stored. */
  get(tokenHash: string): Promise<TokenFlowRecord | null> {
    return Promise.resolve(this.#byHash.get(tokenHash) ?? null);
  }

  /** Claim the record if still unconsumed; `false` when unknown or already spent. */
  markConsumed(tokenHash: string, consumedAt: number): Promise<boolean> {
    const record = this.#byHash.get(tokenHash);
    if (!record || record.consumedAtMs !== undefined) {
      return Promise.resolve(false);
    }
    record.consumedAtMs = consumedAt;
    return Promise.resolve(true);
  }

  /**
   * Drop every still-pending record matching the given `(purpose, subject)`.
   * Already-consumed records are kept so {@link TokenFlowService.inspect} can
   * still report `consumed` rather than the generic `invalid`.
   */
  deleteBySubject(purpose: string, subject: string): Promise<void> {
    this.#deletePending(purpose, subject);
    return Promise.resolve();
  }

  /**
   * Drop the pending records for the record's `(purpose, subject)` and save
   * it, in one synchronous step.
   */
  replacePending(record: TokenFlowRecord): Promise<void> {
    this.#deletePending(record.purpose, record.subject);
    this.#byHash.set(record.tokenHash, record);
    return Promise.resolve();
  }

  #deletePending(purpose: string, subject: string): void {
    for (const [hash, record] of this.#byHash) {
      if (
        record.purpose === purpose &&
        record.subject === subject &&
        record.consumedAtMs === undefined
      ) {
        this.#byHash.delete(hash);
      }
    }
  }
}
