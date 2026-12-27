/**
 * Email one-time-code primitives — the "email me a code" half of passwordless
 * sign-in, and a reusable step-up factor.
 *
 * A short numeric code has a different threat model than a URL token: it is
 * **guessable online** (a 6-digit code is one in a million), so unlike
 * {@link TokenFlowService} tokens every code carries an attempt budget — each
 * verification attempt is counted and the code is invalidated (`locked`) when
 * the budget is spent. Codes are stored **hashed** (SHA-256, domain-bound to
 * the email + purpose) and the hashes are compared in constant time; the raw
 * code exists only in the delivery callback.
 *
 * Storage is an app-owned {@link OtpStore} (a {@link MemoryOtpStore} ships for
 * dev/tests) and delivery is a caller-supplied callback — the package owns the
 * lifecycle, never your tables or your mailer. `purpose` is a free string, so
 * one service can issue sign-in, step-up, and verification codes.
 *
 * @module
 */

import { rejectLegacyTime } from "../utils/_time-options.ts";
import { enforces, positiveInteger, positiveMs } from "./_options.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
import { sha256Hash } from "../server/utils/hash.ts";
import { timingSafeEqualString } from "../utils/crypto.ts";
import { Secret } from "../models/secret.ts";
import { enforceRateLimit, type RateLimiter } from "./rate-limit.ts";

function foldEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * The rate-limit key a one-time-code request is throttled under. Exported so
 * `IdentityService` throttles its sign-in-code flow under the very key
 * {@link EmailOtpService} would, instead of re-typing the format and drifting
 * into two windows for one operation.
 *
 * The email is case-folded, matching how {@link EmailOtpService} folds at its
 * entry points, so casing variants of one mailbox share a window rather than
 * each earning a fresh send budget.
 */
export function otpRateKey(purpose: string, email: string): string {
  return `otp:${purpose}:${foldEmail(email)}`;
}

/**
 * A stored one-time-code record. Holds the code's **hash**, never the raw
 * code — a leaked record can't be replayed, and a 6-digit hash space is only
 * brute-forceable while the record is live and has attempts left.
 */
export interface OtpRecord {
  /** Opaque unique id (the store's key for attempt/consume updates). */
  id: string;
  /** The email the code was issued to, case-folded by the service. */
  email: string;
  /** What the code authorizes (e.g. `"signin"`). */
  purpose: string;
  /**
   * Account id the code was issued for, when account-bound. Persist it: a
   * code verifies only for the same subject it was issued with.
   */
  subject?: string;
  /** Hash of the raw code (opaque to the store; the service computes it). */
  codeHash: string;
  /** Expiry, epoch ms. */
  expiresAtMs: number;
  /**
   * Verification attempts recorded so far — every checked attempt, counted
   * before the code is compared, not only the wrong ones.
   */
  attempts: number;
  /**
   * Attempt budget; a wrong code on the attempt that reaches it invalidates
   * the code.
   */
  maxAttempts: number;
  /** Created, epoch ms. */
  createdAtMs: number;
}

/**
 * App-owned persistence for {@link EmailOtpService}. "Active" means neither
 * consumed nor invalidated; expiry stays the service's concern so it can report
 * `expired` distinctly. Back it with your database in production.
 */
export interface OtpStore {
  /** Persist a new active record. */
  create(record: OtpRecord): Promise<void>;
  /**
   * The active record with the greatest `createdAtMs` for `(email, purpose)`, or
   * `null` — ordered by `createdAtMs`, never by insertion, since `consume`
   * retires records by the same field. Must still return an expired record —
   * the service reports expiry itself.
   */
  findActive(email: string, purpose: string): Promise<OtpRecord | null>;
  /**
   * Atomically increment a record's attempt count and return the new count
   * (0 if unknown). Must be a single atomic operation (e.g.
   * `UPDATE … SET attempts = attempts + 1 RETURNING attempts`), never a
   * read-then-write: {@link EmailOtpService.verify} gates the guess budget on
   * the returned value, so a non-atomic implementation lets concurrent
   * verifies bypass `maxAttempts`. An unknown id must take this same atomic
   * persistence path, not an in-process pre-check: verification uses one to
   * equalize missing-record and live-record failures.
   */
  recordAttempt(id: string): Promise<number>;
  /**
   * Atomically consume an active code. Return `true` only to the caller that
   * removed it from the active set; concurrent or repeated claims return
   * `false`. Use a conditional delete/update with RETURNING in persistent stores.
   *
   * A successful claim also deactivates every other active record for the same
   * `(email, purpose)` created no later than the claimed one, in the same
   * atomic operation, so a sign-in with the newest code leaves no older code
   * redeemable. Records created after it, other pairs, and — when the claim
   * fails — every record stay active. A store that keeps one active code per
   * pair already satisfies this.
   */
  consume(id: string): Promise<boolean>;
  /**
   * Deactivate the one record with this id, for a code that was never usable —
   * the send carrying it failed. Separate from {@link OtpStore.consume} so a
   * store that records *why* a code left the active set can tell a redeemed
   * code from a discarded one, and from {@link OtpStore.invalidate} so a
   * concurrent request's code survives, older or newer. Unlike `consume`, it
   * deactivates no other record. A no-op for an unknown id.
   */
  invalidateById(id: string): Promise<void>;
  /** Deactivate every active record for `(email, purpose)`. */
  invalidate(email: string, purpose: string): Promise<void>;
}

/** Options for {@link EmailOtpService}. */
export interface EmailOtpServiceOptions {
  /** App-owned code storage. */
  store: OtpStore;
  /** Code length in digits. Defaults to `6`. */
  digits?: number;
  /** Code lifetime in ms. Defaults to 10 minutes. */
  ttlMs?: number;
  /** Wrong-attempt budget before the code is invalidated. Defaults to `5`. */
  maxAttempts?: number;
  /**
   * Throttles {@link EmailOtpService.request} per `(purpose, email)` (key
   * {@link otpRateKey}, which case-folds the email so casing variants of one
   * mailbox cannot each earn a fresh send budget). When exceeded and
   * `protectionMode` is `"enforce"`, `request` throws
   * {@link IdentityError} `rate_limited`. A limiter whose
   * `check` itself throws is trapped the way every identity flow traps it:
   * under `"enforce"` it fails closed as the same `rate_limited` error, and
   * under `"log-only"` the attempt proceeds. For direct use of this service;
   * `IdentityService` never sets it, because it throttles the sign-in-code flow
   * itself and a second limiter reachable only on the known-email path would be
   * an enumeration oracle.
   */
  rateLimiter?: RateLimiter;
  /**
   * `"enforce"` (default) blocks a rate-limited request; `"log-only"` lets it
   * proceed so adopters can observe thresholds before turning enforcement on.
   */
  protectionMode?: "enforce" | "log-only";
  /** Time source for code expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/** Options for {@link EmailOtpService.request}. */
export interface RequestOtpOptions {
  /** The email the code is issued to. Case-folded, so casing need not match later. */
  email: string;
  /** What the code authorizes (e.g. `"signin"`); free string. */
  purpose: string;
  /** Immutable account id to bind this code to, when account-bound. */
  subject?: string;
  /**
   * Receives the raw code for delivery — the only place it ever exists. Send
   * it via your transport; it is not stored or recoverable. `codeId` identifies
   * the stored record, for {@link EmailOtpService.invalidateCode} when a send
   * fails. Call `code.expose()` for its text.
   */
  onDeliver: (
    code: Secret,
    expiresAt: number,
    codeId: string,
  ) => Promise<void> | void;
}

/** What {@link EmailOtpService.request} returns after storing + delivering. */
export interface RequestedOtp {
  /** When the code expires, epoch ms. */
  expiresAtMs: number;
  /**
   * The stored record's id — pass it to
   * {@link EmailOtpService.invalidateCode} to drop exactly this code.
   */
  id: string;
}

/** Options for {@link EmailOtpService.verify}. */
export interface VerifyOtpOptions {
  /** The email the code was issued to. Case-folded, so any casing matches. */
  email: string;
  /** The purpose the code was issued for. */
  purpose: string;
  /** Immutable account id that must match the issuance-time subject. */
  subject?: string;
  /** The submitted code; whitespace is tolerated. */
  code: string;
}

/**
 * The outcome of {@link EmailOtpService.verify}. `invalid` covers both a wrong
 * code and no active code — indistinguishable on purpose. `locked` is reported
 * on the attempt that spends the budget (and on any concurrent attempt past
 * it); afterwards the code is gone and further tries report `invalid`.
 */
export type VerifyOtpResult =
  | { status: "success" }
  | { status: "invalid" }
  | { status: "expired" }
  | { status: "locked" };

function generateNumericCode(digits: number): string {
  if (!Number.isInteger(digits) || digits < 1) {
    throw new RangeError("digits must be a positive integer");
  }
  let code = "";
  while (code.length < digits) {
    const bytes = crypto.getRandomValues(new Uint8Array(digits * 2));
    for (const byte of bytes) {
      if (byte < 250 && code.length < digits) code += String(byte % 10);
    }
  }
  return code;
}

function hashOtpCode(
  email: string,
  purpose: string,
  code: string,
): Promise<string> {
  return sha256Hash(`${purpose}\n${email}\n${code}`);
}

const DEFAULT_DIGITS = 6;
const DEFAULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_MAX_ATTEMPTS = 5;
const MAX_DIGITS = 64;
// Service-issued ids are UUIDv4 values, so the nil UUID is reserved for the
// unknown-record attempt that keeps verification persistence work uniform.
const DUMMY_ATTEMPT_ID = "00000000-0000-0000-0000-000000000000";

/**
 * Issues and verifies short-lived numeric one-time codes over an app-owned
 * {@link OtpStore}. Purpose-generic: one instance can serve sign-in, step-up,
 * and verification codes.
 *
 * @example
 * ```ts
 * const otp = new EmailOtpService({ store: new MemoryOtpStore() });
 * await otp.request({
 *   email: user.email,
 *   purpose: "signin",
 *   onDeliver: (code) => mailer.send(user.email, `Your code: ${code}`),
 * });
 * // …the user types the code back in…
 * const result = await otp.verify({ email: user.email, purpose: "signin", code });
 * if (result.status === "success") await establishSession(user);
 * ```
 */
export class EmailOtpService {
  readonly #store: OtpStore;
  readonly #digits: number;
  readonly #ttlMs: number;
  readonly #maxAttempts: number;
  readonly #rateLimiter?: RateLimiter;
  readonly #enforce: boolean;
  readonly #clock: Clock;

  /**
   * Wires the app-owned store and applies the digit/TTL/attempt defaults.
   *
   * @throws {TypeError} When `digits` is not an integer from 1 to 64,
   * `maxAttempts` is not a positive integer, `ttlMs` is not a positive number
   * of milliseconds, or `protectionMode` is neither `"enforce"` nor
   * `"log-only"`.
   */
  constructor(options: EmailOtpServiceOptions) {
    this.#store = options.store;
    this.#digits = positiveInteger(
      "EmailOtpService digits",
      options.digits ?? DEFAULT_DIGITS,
      MAX_DIGITS,
    );
    this.#ttlMs = positiveMs(
      "EmailOtpService ttlMs",
      options.ttlMs ?? DEFAULT_TTL_MS,
    );
    this.#maxAttempts = positiveInteger(
      "EmailOtpService maxAttempts",
      options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS,
    );
    this.#rateLimiter = options.rateLimiter;
    this.#enforce = enforces(options.protectionMode, "EmailOtpService");
    this.#clock = options.clock ?? systemClock;
  }

  /**
   * Mint a code for `(email, purpose)`: invalidates any prior active code,
   * stores the new code's hash, and hands the raw code to `onDeliver`. Throws
   * {@link IdentityError} `rate_limited` when a configured `rateLimiter` is
   * exceeded — or is itself broken — in enforce mode; nothing is stored or
   * delivered on that path.
   *
   * A throw from `onDeliver` propagates and the stored code stays active — so a
   * failed send would otherwise leave a live, unsent code behind. Trap it and
   * call {@link EmailOtpService.invalidateCode} with the `codeId` you were
   * handed if that matters (which is what `IdentityService` does for its
   * `sendSignInCode` hook).
   */
  async request(options: RequestOtpOptions): Promise<RequestedOtp> {
    const { purpose } = options;
    const email = foldEmail(options.email);
    await enforceRateLimit({
      rateLimiter: this.#rateLimiter,
      key: otpRateKey(purpose, email),
      message: "too many code requests",
      enforce: this.#enforce,
    });
    await this.#store.invalidate(email, purpose);
    const code = generateNumericCode(this.#digits);
    const now = this.#clock.now();
    const expiresAt = now + this.#ttlMs;
    const id = crypto.randomUUID();
    await this.#store.create({
      id,
      email,
      purpose,
      subject: options.subject,
      codeHash: await hashOtpCode(email, purpose, code),
      expiresAtMs: expiresAt,
      attempts: 0,
      maxAttempts: this.#maxAttempts,
      createdAtMs: now,
    });
    await options.onDeliver(new Secret(code), expiresAt, id);
    return { expiresAtMs: expiresAt, id };
  }

  /**
   * Drop **every** active code for `(email, purpose)` without verifying one —
   * for an abandoned flow, or an email that no longer belongs to the account.
   * A no-op when none is active.
   *
   * Not for a failed send: a slow failure would drop whatever code is active
   * *now*, which may be a newer one a retry already delivered. Use
   * {@link EmailOtpService.invalidateCode} there.
   */
  invalidate(email: string, purpose: string): Promise<void> {
    return this.#store.invalidate(foldEmail(email), purpose);
  }

  /**
   * Drop exactly the code with this id — the `codeId` handed to `onDeliver`, or
   * {@link RequestedOtp.id}. Scoped to the one record, so a code another
   * request has since minted and delivered survives. A no-op for an unknown id.
   */
  invalidateCode(id: string): Promise<void> {
    return this.#store.invalidateById(id);
  }

  /**
   * Check a submitted code against the active record for `(email, purpose)`.
   * The submitted code is hashed and a constant-time compare runs even when no
   * active record exists. That path records an attempt against a reserved,
   * unknown id so it performs the same persistence operation as a live wrong
   * code without spending any real code's budget. The live attempt is reserved
   * atomically — via the store's `recordAttempt` return value — **before** the
   * compare, so concurrent verifies of one live code can't each test a guess
   * against a stale pre-increment count: at most `maxAttempts` guesses ever
   * reach the comparison. Spending the budget invalidates the code (`locked`);
   * success consumes it (single-use) and, through {@link OtpStore.consume},
   * retires any older code for the pair that overlapping requests left active.
   */
  async verify(options: VerifyOtpOptions): Promise<VerifyOtpResult> {
    const { purpose } = options;
    const email = foldEmail(options.email);
    const code = options.code.replaceAll(/\s+/g, "");
    const submittedHash = await hashOtpCode(email, purpose, code);
    const record = await this.#store.findActive(email, purpose);
    if (!record || record.subject !== options.subject) {
      await this.#store.recordAttempt(DUMMY_ATTEMPT_ID);
      timingSafeEqualString(submittedHash, submittedHash);
      return { status: "invalid" };
    }
    rejectLegacyTime(record, "expiresAt", "Ms");
    if (!Number.isFinite(record.expiresAtMs))
      throw new TypeError("Expected finite expiresAtMs");
    if (record.expiresAtMs <= this.#clock.now()) return { status: "expired" };

    const attempts = await this.#store.recordAttempt(record.id);
    if (attempts > record.maxAttempts) {
      await this.#store.invalidate(email, purpose);
      return { status: "locked" };
    }
    if (timingSafeEqualString(record.codeHash, submittedHash)) {
      return {
        status: (await this.#store.consume(record.id)) ? "success" : "invalid",
      };
    }
    if (attempts === record.maxAttempts) {
      await this.#store.invalidate(email, purpose);
      return { status: "locked" };
    }
    return { status: "invalid" };
  }
}

/**
 * In-memory {@link OtpStore} for development and tests. Records are lost on
 * restart; back the contract with a database for production.
 */
export class MemoryOtpStore implements OtpStore {
  #records = new Map<string, OtpRecord>();
  #active = new Set<string>();

  /** Persist a record and mark it active. */
  create(record: OtpRecord): Promise<void> {
    this.#records.set(record.id, record);
    this.#active.add(record.id);
    return Promise.resolve();
  }

  /**
   * The active record with the greatest `createdAtMs` for `(email, purpose)`,
   * expired or not; else `null`.
   */
  findActive(email: string, purpose: string): Promise<OtpRecord | null> {
    let latest: OtpRecord | null = null;
    for (const id of this.#active) {
      const record = this.#records.get(id);
      if (
        record &&
        record.email === email &&
        record.purpose === purpose &&
        (!latest || record.createdAtMs >= latest.createdAtMs)
      ) {
        latest = record;
      }
    }
    return Promise.resolve(latest);
  }

  /** Bump a record's attempt count; returns the new count, or 0 if unknown. */
  recordAttempt(id: string): Promise<number> {
    const record = this.#records.get(id);
    if (!record) return Promise.resolve(0);
    record.attempts++;
    return Promise.resolve(record.attempts);
  }

  /**
   * Atomically deactivate one active record and, when it was claimed, the
   * older active records for its `(email, purpose)`; return whether it was
   * claimed.
   */
  consume(id: string): Promise<boolean> {
    const claimed = this.#records.get(id);
    if (!claimed || !this.#active.delete(id)) return Promise.resolve(false);
    for (const activeId of [...this.#active]) {
      const record = this.#records.get(activeId);
      if (
        record &&
        record.email === claimed.email &&
        record.purpose === claimed.purpose &&
        record.createdAtMs <= claimed.createdAtMs
      ) {
        this.#active.delete(activeId);
      }
    }
    return Promise.resolve(true);
  }

  /** Deactivate one undelivered record; a no-op if the id is unknown. */
  invalidateById(id: string): Promise<void> {
    this.#active.delete(id);
    return Promise.resolve();
  }

  /** Deactivate every active record for `(email, purpose)`. */
  invalidate(email: string, purpose: string): Promise<void> {
    for (const id of [...this.#active]) {
      const record = this.#records.get(id);
      if (record && record.email === email && record.purpose === purpose) {
        this.#active.delete(id);
      }
    }
    return Promise.resolve();
  }
}
