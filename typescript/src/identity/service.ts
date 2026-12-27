/**
 * `IdentityService` — composable functions for an app that owns its login.
 *
 * Orchestrates the identity primitives ({@link PasswordIdentityService},
 * {@link TokenFlowService}, delivery hooks, {@link RevocableSessionService})
 * over an **app-owned** {@link IdentityUserStore} into the flows a single app
 * needs: sign-up, sign-in, password reset, email verification, and passwordless
 * sign-in (magic links + one-time codes). These are plain
 * methods you call from your own routes/loaders/actions — there is no opinionated
 * mounted framework here. A thin, optional Hono route factory lives in
 * `@udibo/oauth2/hono/identity` for apps that want the endpoints mounted.
 *
 * Storage-agnostic by design: every flow addresses users by opaque id and the
 * {@link IdentityUserStore} is yours — back it with whatever database, ORM, and
 * schema your app already uses. The library composes the flows; it never owns
 * your tables.
 *
 * @module
 */

import { enforces, nonNegativeMs, positiveMs } from "./_options.ts";
import type { Secret, SecretInput } from "../models/secret.ts";
import type { Clock } from "../utils/clock.ts";
import { delay } from "../utils/_delay.ts";
import {
  buildResetUrl,
  buildSignInUrl,
  buildUnlockUrl,
  buildVerificationUrl,
  type DeliveryHooks,
  type DeliveryMessage,
} from "./delivery.ts";
import {
  SIGN_IN_LINK_BINDING_PARAM,
  verifySignInLinkBinding,
} from "./sign-in-link-binding.ts";
import type { AccountLockout, LockoutFailureResult } from "./lockout.ts";
import {
  type PasswordCredential,
  type PasswordHasher,
  PasswordIdentityService,
} from "./password.ts";
import {
  type ResolvedToken,
  type TokenFlowService,
  TokenPurpose,
} from "./token-flow.ts";
import type { RevocableSessionService } from "./session.ts";
import {
  assertPasswordPolicy,
  type PasswordPolicy,
} from "./password-policy.ts";
import { IdentityError } from "./errors.ts";
import {
  DefaultRateLimiter,
  enforceRateLimit,
  MemoryRateLimitStore,
  type RateLimiter,
} from "./rate-limit.ts";
import { EmailOtpService, otpRateKey, type OtpStore } from "./otp.ts";
import {
  dispatchIdentityEvent,
  type IdentityEvent,
  type IdentityEventHook,
  type RateLimitedEventInit,
} from "./events.ts";
import {
  findLegacyVerifier,
  type LegacyPasswordVerifier,
  PasswordNotCheckedError,
} from "./migration.ts";

/** The minimum the identity flows require of your user record. */
export interface IdentityUser {
  /** Opaque user id the flows address users by; never interpreted by the library. */
  id: string;
}

/**
 * Extra state an {@link IdentityUserStore.replaceCredential} write must still
 * find, compared in the same database operation as the credential.
 */
export interface ReplaceCredentialBinding {
  /**
   * The imported foreign hash an upgrade-on-login verified. Present only
   * when `expected` is `undefined`; the write must fail unless
   * {@link IdentityUserStore.getLegacyCredential} would still return exactly
   * this value.
   */
  legacyCredential?: string;
}

/**
 * App-owned user storage the identity flows orchestrate. You implement it over
 * your own database/ORM; the flows only ever address users by opaque id, so the
 * backing store stays entirely yours.
 */
export interface IdentityUserStore<U extends IdentityUser> {
  /**
   * Create a user from a sign-up `profile` (your app's fields — validate them)
   * plus the hashed password credential.
   */
  create: (
    profile: Record<string, unknown>,
    credential: PasswordCredential,
  ) => Promise<U>;
  /**
   * Find a user by a sign-in identifier (email/username/phone). An identifier
   * must reach at most one account: when one account's login may equal
   * another's email, refuse that in `create` with `identifier_taken`, or the
   * winner is whichever row the query returns first. The service never calls
   * this with an empty identifier.
   */
  findByIdentifier: (identifier: string) => Promise<U | undefined>;
  /**
   * Find a user by email (password-reset / sign-in-link requests).
   *
   * Also called when a mailed reset, sign-in or account-unlock link is
   * redeemed: the link works only while this still resolves the address it
   * was sent to to the same user. Normalize as at write time; a lookup that
   * case-folds lets a link requested with different casing still redeem.
   */
  findByEmail: (email: string) => Promise<U | undefined>;
  /**
   * The email address stored for `user`, the one {@link findByEmail} matched.
   * {@link IdentityService.requestPasswordReset},
   * {@link IdentityService.requestSignInLink} and
   * {@link IdentityService.requestSignInCode} mail and bind their credential
   * to this address instead of the string the requester typed, so a lookup
   * that folds case or Unicode never addresses mail to a spelling the account
   * does not hold. Return `undefined` when the user has no address; nothing is
   * mailed then, and {@link IdentityService.verifySignInCode} answers
   * `invalid`. A throw is treated like a failed mint: nothing is sent and the
   * request resolves as for an unknown address. The per-address request
   * throttles key on the
   * typed address, lower-cased, so pass one normalized the way
   * `findByEmail` folds it when that fold goes beyond letter case.
   */
  emailOf: (user: U) => string | undefined | Promise<string | undefined>;
  /**
   * The user's stored password credential, or `undefined`.
   *
   * Must reflect every write committed before a
   * {@link IdentityUserStore.replaceCredential} call returned `false` — read
   * the primary, never a cache, a lagging replica, or a snapshot shared with
   * the compare-and-set. The service re-reads through this to decide a sign-in
   * that lost the compare-and-set, so a stale read lets a password retired by
   * the winning write still sign in.
   */
  getCredential: (userId: string) => Promise<PasswordCredential | undefined>;
  /** Replace the user's password credential (reset / change). */
  setCredential: (
    userId: string,
    credential: PasswordCredential,
  ) => Promise<void>;
  /**
   * Complete a password reset in one transaction: replace the credential,
   * drop any imported hash, and revoke **every** session of the user. Return
   * the number of sessions revoked. On a throw, none of the three may have
   * happened.
   *
   * {@link IdentityService.resetPassword} calls it after spending the reset
   * link. Keep the credential and the sessions in one database so a
   * session-store outage cannot leave a reset with the new password set and
   * the old sessions live. A configured `sessions` service is still called after
   * this commits, for session state outside the transaction, such as a cache.
   * Its `revokeAllByUser` then finds nothing left in the shared database.
   */
  resetCredential: (
    userId: string,
    credential: PasswordCredential,
  ) => Promise<number>;
  /**
   * Atomically replace the credential only if it still equals `expected`.
   * `undefined` expects no native credential, for an imported-password upgrade.
   * For that upgrade the service also passes
   * {@link ReplaceCredentialBinding.legacyCredential}, the imported hash it
   * verified: write only while the stored imported hash still equals it, so
   * an upgrade cannot write back a password that was removed or replaced
   * while its verify ran. Return `false` without writing if anything changed. Compare all stored
   * credential fields in the same database operation as the write, never read
   * then write. On `false` the service re-reads the credential and re-verifies
   * the password against it, so a concurrent sign-in that rehashed first still
   * lets this one in while a reset or change to a different password rejects
   * it. Sign-in calls it for automatic rehash and imported credential
   * upgrades.
   */
  replaceCredential: (
    userId: string,
    expected: PasswordCredential | undefined,
    credential: PasswordCredential,
    binding?: ReplaceCredentialBinding,
  ) => Promise<boolean>;
  /**
   * Mark the user's email verified. {@link IdentityService.verifyEmail} calls
   * it before spending the verification link.
   *
   * `email` is the address the verification token was **issued for**, when the
   * token carried one. Your implementation must only flip the flag when the
   * user's current email still equals it (`WHERE id = $userId AND email =
   * $email`) — otherwise a link minted for one address verifies whatever
   * address the account holds when the link is clicked, letting an attacker
   * mark a victim's address verified by changing the account email after
   * requesting the link.
   *
   * Must be idempotent: it runs before the single-use token is consumed, so a
   * retried link calls it again.
   */
  markEmailVerified: (userId: string, email?: string) => Promise<void>;
  /**
   * The user's imported foreign password hash (bcrypt/argon2/PBKDF2/… PHC
   * string), or `null` once migrated or never imported. A store that never
   * imported passwords resolves `null`. With a `legacyCredential` column it
   * enables upgrade-on-login: {@link IdentityService.signIn} verifies this
   * hash with the configured `legacyVerifiers` only while the user has no
   * native credential (the native credential, once set, is authoritative —
   * a wrong password never falls back to the imported hash). Only consulted
   * when `legacyVerifiers` is set.
   */
  getLegacyCredential: (userId: string) => Promise<string | null>;
  /**
   * Drop the user's imported foreign hash once it is superseded — after a
   * successful upgrade-on-login and after {@link IdentityService.resetPassword}.
   * A lingering foreign hash keeps the old imported password alive as a
   * fallback — ignored while a native credential exists, but it would come
   * back to life if the native credential is ever removed. Called at most
   * once per user per supersession; a store that never imported passwords
   * does nothing.
   */
  clearLegacyCredential: (userId: string) => Promise<void>;
}

/**
 * Per-flow limiter overrides for {@link IdentityServiceOptions.rateLimiters}.
 * One key per throttled flow, each falling back to
 * {@link IdentityServiceOptions.rateLimiter} when unset. `signInCode` covers
 * both requesting and verifying a code — they share the `otp:signin:` key.
 */
export interface IdentityRateLimiters {
  /**
   * `signin:<identifier>` — {@link IdentityService.signIn}. The identifier is
   * trimmed, then either passed through
   * {@link IdentityServiceOptions.normalizeIdentifier} or, without it,
   * lower-cased.
   */
  signIn?: RateLimiter;
  /** `pwreset:<email>` — {@link IdentityService.requestPasswordReset}. */
  passwordReset?: RateLimiter;
  /** `verifyemail:<userId>` — {@link IdentityService.requestEmailVerification}. */
  emailVerification?: RateLimiter;
  /** `unlock:<userId>` — {@link IdentityService.requestAccountUnlock}. */
  accountUnlock?: RateLimiter;
  /** `pwless:<email>` — {@link IdentityService.requestSignInLink}. */
  signInLink?: RateLimiter;
  /** `otp:signin:<email>` — request and verify of a sign-in code. */
  signInCode?: RateLimiter;
}

/** Options for {@link IdentityService}. */
export interface IdentityServiceOptions<U extends IdentityUser> {
  /** App-owned user storage. */
  users: IdentityUserStore<U>;
  /**
   * Token flow for the emailed links (verification, reset, unlock, sign-in).
   * The methods that mint or consume them throw an `Error` without it.
   */
  tokens?: TokenFlowService;
  /**
   * Password hasher. Defaults to a new {@link PasswordIdentityService}
   * (PBKDF2-SHA-256). Any {@link PasswordHasher} works, so argon2 or scrypt
   * plug in with your own dependency. When the hasher's `needsRehash`
   * answers `true`, {@link IdentityService.signIn} transparently re-hashes
   * and stores the credential through the user store's `replaceCredential`.
   */
  passwords?: PasswordHasher;
  /**
   * Foreign password-hash verifiers for **upgrade-on-login**, tried in order.
   * When set, {@link IdentityService.signIn} — for a user with no native
   * credential yet — reads the imported hash via
   * {@link IdentityUserStore.getLegacyCredential} and verifies it with the first
   * verifier whose `canVerify` accepts it. On a match it signs the user in.
   * When the store implements {@link IdentityUserStore.replaceCredential}, it
   * first rehashes the password into the native format; on success it clears
   * the imported hash ({@link IdentityUserStore.clearLegacyCredential}) and
   * emits a `password.upgraded` event. If that write reports the credential
   * already replaced, the password must verify against the new credential or
   * sign-in fails; if the write throws, the user is signed in without the
   * upgrade. The package ships
   * {@link pbkdf2Verifier} built-in; bcrypt/argon2/scrypt are bring-your-own via
   * the {@link LegacyPasswordVerifier} seam (no dep-free implementation exists).
   * A verifier that throws {@link PasswordNotCheckedError} is refused like a
   * wrong password but not counted toward the `lockout`, and `sign_in.failed`
   * reports reason `not_checked`.
   */
  legacyVerifiers?: LegacyPasswordVerifier[];
  /**
   * Minimum wall-clock duration of a **failed** {@link IdentityService.signIn},
   * in ms. Defaults to `250`. Every rejection — unknown identifier, locked
   * account, no password set, wrong native password, wrong imported password —
   * is held to the same minimum duration, measured from its timing-sensitive
   * work, so branches that finish under it are indistinguishable by
   * response time. {@link IdentityService.requestPasswordReset},
   * {@link IdentityService.requestSignInLink},
   * {@link IdentityService.requestSignInCode} and invalid
   * {@link IdentityService.verifySignInCode} results are held to it too, known
   * email or not, so their hooks should hand off and return within it.
   *
   * Set it above your slowest refusal. For password sign-in that includes the
   * slowest configured {@link IdentityServiceOptions.legacyVerifiers} plus one
   * password hash; for mailed and code flows it includes account-store work and
   * synchronous hooks. A branch that outruns the floor returns as soon as its
   * own work finishes: whatever it spends *above* the floor stays visible, so
   * raising a work factor or changing a store or hook means re-checking this
   * number.
   *
   * `0` disables the floor entirely, which restores that signal in full — the
   * one value that turns it off. Anything else out of range (negative, `NaN`,
   * `Infinity`) is refused at construction.
   * Successful sign-ins are never delayed.
   */
  failedSignInFloorMs?: number;
  /**
   * Waits out the rest of {@link failedSignInFloorMs} after a refusal, given
   * the milliseconds left. Defaults to a real timer. Pass a fake in tests to
   * check how long a refusal was held without waiting; in production keep the
   * default, because a sleeper that returns early turns the floor off.
   *
   * @example
   * ```ts
   * import { IdentityService, type IdentityUserStore } from "@udibo/oauth2/identity";
   *
   * declare const users: IdentityUserStore<{ id: string }>;
   * const waits: number[] = [];
   * const identity = new IdentityService({
   *   users,
   *   sleep: async (ms) => {
   *     waits.push(ms);
   *   },
   * });
   * ```
   */
  sleep?: (ms: number) => Promise<void>;
  /**
   * Canonical form of a sign-in identifier, applied after trimming by
   * {@link IdentityService.signIn} and
   * {@link IdentityService.resetSignInThrottle}. `signIn` passes the result to
   * {@link IdentityUserStore.findByIdentifier}, `resolveUnknownIdentifier` and
   * its events, and keys the sign-in throttle window on it exactly as
   * returned. Give it the form your store resolves accounts by: lower-case an
   * email, strip a phone number's formatting, keep a username's case when your
   * store holds `Bob` and `bob` as two accounts. Without it the identifier is
   * only trimmed and the window is keyed on its `toLowerCase()` form, so
   * casings that function folds together share one window, and a successful
   * sign-in under any of them clears it.
   *
   * @example
   * ```ts
   * import { IdentityService, type IdentityUserStore } from "@udibo/oauth2/identity";
   *
   * declare const users: IdentityUserStore<{ id: string }>;
   *
   * const identity = new IdentityService({
   *   users,
   *   normalizeIdentifier: (identifier) =>
   *     identifier.includes("@") ? identifier.toLowerCase() : identifier,
   * });
   * ```
   */
  normalizeIdentifier?: (identifier: string) => string;
  /**
   * Resolve a sign-in whose identifier matches no account, typically by
   * checking the password against the system your users are moving from and
   * creating the account on a match. {@link IdentityService.signIn} calls it
   * only after the sign-in throttle admits the attempt and
   * {@link IdentityUserStore.findByIdentifier} finds no account. It receives
   * the identifier in its {@link normalizeIdentifier} form and the password
   * exactly as submitted.
   *
   * Return the user to sign them in: typically the account you just created
   * for this identifier with this password. The service signs it in only when
   * {@link IdentityUserStore.findByIdentifier} now finds that same account for
   * the identifier and its stored credential accepts the submitted password, so
   * a resolver can never sign in an account the identifier does not reach (a
   * casing variant, an account your store hides from sign-in) or one whose own
   * password differs. On a uniqueness conflict, return `null` or throw rather
   * than the existing row. The service then refuses a locked account under
   * `"enforce"`, as for any other sign-in, and otherwise resets the throttle
   * and the lockout count and emits `sign_in.succeeded`. Return `null` to
   * refuse; an account that fails the check above is refused the same way.
   * A throw
   * also refuses: the service logs that the resolver threw, never the error
   * itself, which may carry the password. A refusal returns the same `null`,
   * runs the same equalizing password hash, emits the same `sign_in.failed`
   * event with reason `unknown_identifier`, and is held to the same
   * {@link failedSignInFloorMs} as an unknown identifier with no resolver. A
   * resolver that did not check the password at all throws
   * {@link PasswordNotCheckedError} instead: it is refused the same way, not
   * logged, and the event reports reason `not_checked`.
   *
   * The resolver's own running time adds to the refusal's work, so set
   * {@link failedSignInFloorMs} above its slowest refusal plus one password
   * hash. A refusal after the other system accepted the password (the create
   * failed) is usually the slowest: your request timeout, the hash and write
   * of the create, then the service's hash. Below that, response time tells an
   * unauthenticated caller which identifiers had no local account, or that a
   * guessed password works on the other system. Only the
   * per-identifier throttle bounds how often it runs, and only when a
   * sign-in rate limiter (`rateLimiter` or `rateLimiters.signIn`) is
   * configured: there is no account to lock, the throttle
   * never stops one password tried across many identifiers, and under
   * `protectionMode: "log-only"` it reports without stopping anything. Limit
   * calls inside the resolver when it reaches another system. Compare the
   * other system's answer against the identifier in the same normalized form
   * your store resolves accounts by.
   *
   * @example Create an account from a password check against another system
   * ```ts
   * import {
   *   IdentityService,
   *   type IdentityUser,
   *   type IdentityUserStore,
   *   PasswordIdentityService,
   * } from "@udibo/oauth2/identity";
   *
   * interface AppUser extends IdentityUser {
   *   email: string;
   * }
   *
   * declare const users: IdentityUserStore<AppUser>;
   * declare function checkPreviousSystem(
   *   email: string,
   *   password: string,
   * ): Promise<{ email: string } | null>;
   *
   * const passwords = new PasswordIdentityService();
   * const identity = new IdentityService<AppUser>({
   *   users,
   *   passwords,
   *   failedSignInFloorMs: 3_000,
   *   resolveUnknownIdentifier: async ({ identifier, password }) => {
   *     const profile = await checkPreviousSystem(identifier, password);
   *     if (profile?.email !== identifier) return null;
   *     return await users.create(
   *       { email: profile.email },
   *       await passwords.hash(password),
   *     );
   *   },
   * });
   * ```
   */
  resolveUnknownIdentifier?: (input: {
    identifier: string;
    password: string;
  }) => Promise<U | null>;
  /**
   * Session revocation, called on a successful password reset. Optional. The
   * reset calls `revokeAllByUser` after
   * {@link IdentityUserStore.resetCredential} commits, so session state the
   * transaction cannot reach is revoked too. Omit it when
   * the store's transaction already covers every place a session lives.
   */
  sessions?: RevocableSessionService;
  /** Delivery transports for the emailed links and sign-in codes. Optional. */
  delivery?: DeliveryHooks;
  /**
   * Base URL (origin, or origin + prefix) used to build the action links
   * passed to delivery hooks. When omitted, hooks receive only the raw `token`.
   */
  baseUrl?: string;
  /**
   * Token lifetimes in ms. Defaults: password reset 1h, email verification 24h,
   * account unlock 1h, sign-in link 15m.
   * {@link IdentityService.requestSignInLink} also takes a per-call `ttlMs`
   * that overrides the sign-in link default for that request. One-time sign-in
   * **codes** are not tokens; their lifetime is
   * {@link IdentityServiceOptions.otp}'s `ttlMs`.
   */
  ttl?: {
    passwordReset?: number;
    emailVerification?: number;
    accountUnlock?: number;
    signInLink?: number;
  };
  /**
   * One-time sign-in codes ("email me a code"). When set,
   * {@link IdentityService.requestSignInCode} and
   * {@link IdentityService.verifySignInCode} run an {@link EmailOtpService}
   * over the app-owned store. Storage and code shape only — the code flow's
   * single throttle is `rateLimiters.signInCode` (falling back to
   * {@link rateLimiter}) under the key `otp:signin:<email>`, so a request for
   * a known email is throttled exactly like one for an unknown email. With
   * neither set, the service counts in the process-local limiter every mail
   * flow falls back to (see {@link rateLimiter}), because a new code resets
   * the per-code guess cap and nothing else would bound guessing. Behind a
   * load balancer, pass a limiter over a shared store.
   */
  otp?: {
    /** App-owned code storage. */
    store: OtpStore;
    /** Code length in digits. Defaults to `6`. */
    digits?: number;
    /** Code lifetime in ms. Defaults to 10 minutes. */
    ttlMs?: number;
    /** Wrong-attempt budget before the code locks. Defaults to `5`. */
    maxAttempts?: number;
  };
  /**
   * Password policy enforced by {@link IdentityService.signUp} and
   * {@link IdentityService.resetPassword} before hashing — always, not only
   * when you configure one. Omitting it leaves the
   * {@link PasswordPolicy} defaults in force: 8–256 characters, no composition
   * rules, no extra validators. The maximum is a DoS guard on the hash input
   * (the hasher itself has none), so every password the app can **store** is
   * bounded in every configuration. {@link IdentityService.signIn} is outside
   * the policy by design — it hashes whatever the request carries, because the
   * equal-work path that hides an unknown identifier has to run on the
   * submitted password as-is. A violation — including a non-string password,
   * which the hasher would otherwise `String`-coerce — throws
   * {@link IdentityError} `weak_password`.
   */
  passwordPolicy?: PasswordPolicy;
  /**
   * Auth-flow rate limiter. When set, {@link IdentityService.signIn} throttles
   * by identifier — an unknown and a known identifier throttle identically, so
   * the limit can't be used to enumerate accounts — throws
   * {@link IdentityError} `rate_limited` (with `retryAfterMs`) when exceeded,
   * and resets the counter on a successful sign-in. Every other flow throttles
   * on the same limiter with its own key: the email-sending requests
   * ({@link IdentityService.requestPasswordReset} per case-folded email,
   * {@link IdentityService.requestEmailVerification} and
   * {@link IdentityService.requestAccountUnlock} per user) and the passwordless
   * flows (`pwless:<email>` for sign-in links, `otp:signin:<email>` for sign-in
   * codes — request and verify share the key; a successful verify resets it),
   * so none of them can drive unbounded sends. IP-based limiting stays a
   * route-layer concern: the service has no request context, which is the
   * correct seam.
   *
   * This is the **default** for every flow; {@link rateLimiters} overrides it
   * per flow when one threshold cannot serve them all. With neither set, the
   * five mail flows still count in one process-local
   * {@link DefaultRateLimiter} over a {@link MemoryRateLimitStore} (10 per
   * address or user per 15 minutes), so no configuration drives unbounded
   * sends; behind a load balancer, pass a limiter over a shared store.
   * `signIn` stays unthrottled without one, because a per-identifier limit
   * lets anyone hold a known account out and the service has no client
   * address to key on instead: throttle it here or at the route.
   */
  rateLimiter?: RateLimiter;
  /**
   * Per-flow limiter overrides. Set one when a single threshold cannot serve
   * every flow — a limit tuned as a sign-in floor is usually far too permissive
   * for the five flows that make the server **send an email to a
   * caller-supplied address** (`passwordReset`, `emailVerification`,
   * `accountUnlock`, `signInLink`, and `signInCode`), which typically want a
   * handful of requests per hour rather than per 15 minutes.
   *
   * Each entry is a whole {@link RateLimiter} — build one
   * {@link DefaultRateLimiter} per flow (they can share a {@link RateLimitStore}; the
   * key prefixes already keep their counters disjoint) or bring your own.
   * Entries left unset fall back to {@link rateLimiter}, so adding this option
   * never changes an existing caller's behavior.
   *
   * @example Throttle the email-sending flows harder than sign-in
   * ```ts
   * const emailFlow = new DefaultRateLimiter({
   *   store: sharedStore,
   *   limit: 3,
   *   windowMs: 60 * 60_000,
   * });
   * const identity = new IdentityService<AppUser>({
   *   users: userStore,
   *   rateLimiter: new DefaultRateLimiter({ store: sharedStore }),
   *   rateLimiters: {
   *     passwordReset: emailFlow,
   *     emailVerification: emailFlow,
   *     accountUnlock: emailFlow,
   *     signInLink: emailFlow,
   *     signInCode: emailFlow,
   *   },
   * });
   * ```
   */
  rateLimiters?: IdentityRateLimiters;
  /**
   * Failed-attempt account lockout. When set, {@link IdentityService.signIn}
   * records consecutive wrong-password failures per account and — once the
   * threshold locks the account — rejects further attempts with the same
   * uniform, timing-equalized `null` an unknown identifier gets (no lockout
   * oracle). Each attempt is counted through
   * {@link AccountLockout.reserveAttempt} before its password is checked,
   * so concurrent guesses cannot exceed the threshold. A successful sign-in resets the count;
   * {@link IdentityService.unlockAccount} clears a lock via an emailed
   * single-use token.
   */
  lockout?: AccountLockout;
  /**
   * How the attack protections respond when tripped. `"enforce"` (the safe
   * default) blocks: rate limiting throws and a locked account can't sign in.
   * `"log-only"` never blocks — events still fire (with `enforced: false`) so
   * adopters can observe thresholds before turning enforcement on.
   */
  protectionMode?: "enforce" | "log-only";
  /**
   * Called with an {@link IdentityEvent} after each flow outcome — the seam for
   * audit capture. Awaited, but isolated: a rejection is logged and swallowed
   * so observability can never break the auth flow. Optional; no-op when
   * absent.
   */
  onEvent?: IdentityEventHook;
  /**
   * Time source for the sign-in-code service this builds from `otp`. Defaults
   * to {@linkcode systemClock}. Pass the same clock to the stores and
   * services you hand it.
   */
  clock?: Clock;
}

/**
 * Outcome of {@link IdentityService.verifyEmail}. `success` carries the verified
 * user; `expired` and `invalid` are distinguished so the UI can offer to resend
 * an expired link rather than showing one generic error.
 *
 * `sign-in-required` (no session) and `wrong-account` (a session for a
 * different user) answer a live link that was not presented by the account it
 * was minted for. The link stays unspent and the address stays unverified, so
 * show a sign-in prompt and let the person retry the same link once signed in
 * as that account.
 */
export type VerifyEmailResult =
  | { status: "success"; userId: string; email?: string }
  | { status: "expired" }
  | { status: "invalid" }
  | { status: "sign-in-required" }
  | { status: "wrong-account" };

/** Input to {@link IdentityService.verifyEmail}. */
export interface VerifyEmailInput {
  /** The token from the emailed verification link. */
  token: string;
  /**
   * The id of the user signed in on the request presenting the link, or
   * `null` when it carries no session. Only that user's own link verifies;
   * read it from your session, never from the request body.
   */
  sessionUserId: string | null;
}

const DEFAULT_RESET_TTL = 60 * 60 * 1000;
const DEFAULT_VERIFY_TTL = 24 * 60 * 60 * 1000;
const DEFAULT_UNLOCK_TTL = 60 * 60 * 1000;
const DEFAULT_SIGNIN_LINK_TTL = 15 * 60 * 1000;
const DEFAULT_FAILED_SIGN_IN_FLOOR_MS = 250;

type SessionRefusal = "sign-in-required" | "wrong-account";

function sessionRefusal(
  sessionUserId: string | null,
  subject: string,
): SessionRefusal | null {
  if (!sessionUserId) return "sign-in-required";
  return sessionUserId === subject ? null : "wrong-account";
}

function foldEmail(email: string): string {
  return email.trim().toLowerCase();
}

const RATE_KEYS: Record<keyof IdentityRateLimiters, (value: string) => string> =
  {
    signIn: (identifier) => `signin:${identifier}`,
    passwordReset: (email) => `pwreset:${foldEmail(email)}`,
    emailVerification: (userId) => `verifyemail:${userId}`,
    accountUnlock: (userId) => `unlock:${userId}`,
    signInLink: (email) => `pwless:${foldEmail(email)}`,
    signInCode: (email) => otpRateKey(TokenPurpose.SignIn, email),
  };

/**
 * Outcome of {@link IdentityService.consumeSignInLink}. `expired` and
 * `invalid` are distinguished so the UI can offer a fresh link for an expired
 * one. No session is created — do that in your app on `success`. `email` is
 * the address the link was sent to, as it was requested; it is absent only for
 * a link minted without one through {@link TokenFlowService.create}.
 * `other-browser` means the link is live but was asked for in another browser;
 * it stays unspent, so the browser that asked can still use it.
 */
export type ConsumeSignInLinkResult =
  | { status: "success"; userId: string; email?: string }
  | { status: "expired" }
  | { status: "invalid" }
  | { status: "other-browser" };

/** Options for {@link IdentityService.consumeSignInLink}. */
export interface ConsumeSignInLinkOptions {
  /**
   * The sign-in link nonce the opening browser holds (from
   * {@link createSignInLinkBinding}, typically read from its cookie). A link
   * requested with a `binding` redeems only when this nonce hashes to it.
   */
  nonce?: SecretInput | null;
  /**
   * Refuse a link minted without a binding as `other-browser`, as well as a
   * mismatched one. Set it once every link your app sends is bound.
   */
  requireBinding?: boolean;
}

/**
 * Outcome of {@link IdentityService.verifySignInCode}. Deliberately only
 * `success` vs `invalid`: a known email whose code expired or hit its attempt
 * cap collapses to `invalid`, identical to an unknown email, so the caller-
 * facing result is not an account-enumeration oracle. The precise reason
 * (`expired`/`locked`/`unknown_email`) is available server-side via the
 * `signin_code.failed` event.
 */
export type VerifySignInCodeResult =
  | { status: "success"; userId: string }
  | { status: "invalid" };

/**
 * Outcome of {@link IdentityService.unlockAccount}. `expired` and `invalid`
 * are distinguished so the UI can offer a fresh link for an expired one.
 */
export type UnlockAccountResult =
  | { status: "success"; userId: string }
  | { status: "expired" }
  | { status: "invalid" };

type TokenDeliveryHook = Exclude<keyof DeliveryHooks, "sendSignInCode">;

type TokenDeliveryRequest = {
  hook: TokenDeliveryHook;
  to: string;
  subject: string;
  ttlMs: number;
  requested: IdentityEvent;
  binding?: string;
};

type ConsumedToken =
  | { status: "success"; resolved: ResolvedToken }
  | { status: "expired" }
  | { status: "invalid" };

type AuthenticateOutcome =
  | "authenticated"
  | "no_password"
  | "wrong_password"
  | "not_checked"
  | "refused";

type LegacyCheck = "verified" | "rejected" | "not_checked";

interface SignInAttempt {
  admit: () => Promise<boolean>;
  fail: () => Promise<void>;
  release: () => Promise<void>;
  abandon: () => Promise<void>;
}

const NOT_CHECKED = Symbol("not checked");

/**
 * Composable own-auth flows. Construct once with your dependencies and call the
 * methods from your routes; the credential form, copy, and session creation stay
 * in your app.
 */
export class IdentityService<U extends IdentityUser> {
  readonly #users: IdentityUserStore<U>;
  readonly #tokens?: TokenFlowService;
  readonly #passwords: PasswordHasher;
  readonly #sessions?: RevocableSessionService;
  readonly #delivery?: DeliveryHooks;
  readonly #baseUrl?: string;
  readonly #ttl: {
    passwordReset: number;
    emailVerification: number;
    accountUnlock: number;
    signInLink: number;
  };
  readonly #passwordPolicy?: PasswordPolicy;
  readonly #rateLimiters: IdentityRateLimiters;
  readonly #otp?: EmailOtpService;
  readonly #lockout?: AccountLockout;
  readonly #enforce: boolean;
  readonly #onEvent?: IdentityEventHook;
  readonly #legacyVerifiers?: readonly LegacyPasswordVerifier[];
  readonly #failedSignInFloorMs: number;
  readonly #sleep: (ms: number) => Promise<void>;
  readonly #resolveUnknownIdentifier?: IdentityServiceOptions<U>["resolveUnknownIdentifier"];
  readonly #normalizeIdentifier?: (identifier: string) => string;

  /**
   * Wires the user store and optional collaborators; applies the TTL and hasher defaults.
   *
   * @throws {TypeError} When `protectionMode` is neither `"enforce"` nor
   * `"log-only"`, a `ttl` is not a positive number of milliseconds, or
   * `failedSignInFloorMs` is negative or not finite.
   */
  constructor(options: IdentityServiceOptions<U>) {
    this.#users = options.users;
    this.#tokens = options.tokens;
    this.#passwords = options.passwords ?? new PasswordIdentityService();
    this.#sessions = options.sessions;
    this.#delivery = options.delivery;
    this.#baseUrl = options.baseUrl;
    this.#ttl = {
      passwordReset: positiveMs(
        "ttl.passwordReset",
        options.ttl?.passwordReset ?? DEFAULT_RESET_TTL,
      ),
      emailVerification: positiveMs(
        "ttl.emailVerification",
        options.ttl?.emailVerification ?? DEFAULT_VERIFY_TTL,
      ),
      accountUnlock: positiveMs(
        "ttl.accountUnlock",
        options.ttl?.accountUnlock ?? DEFAULT_UNLOCK_TTL,
      ),
      signInLink: positiveMs(
        "ttl.signInLink",
        options.ttl?.signInLink ?? DEFAULT_SIGNIN_LINK_TTL,
      ),
    };
    this.#passwordPolicy = options.passwordPolicy;
    this.#normalizeIdentifier = options.normalizeIdentifier;
    // Every mail flow sends to an address the caller names, and a new code
    // resets its own guess count, so each is bounded per address by default.
    const mailLimiter =
      options.rateLimiter ??
      new DefaultRateLimiter({
        store: new MemoryRateLimitStore(),
        clock: options.clock,
      });
    this.#rateLimiters = {
      signIn: options.rateLimiters?.signIn ?? options.rateLimiter,
      passwordReset: options.rateLimiters?.passwordReset ?? mailLimiter,
      emailVerification: options.rateLimiters?.emailVerification ?? mailLimiter,
      accountUnlock: options.rateLimiters?.accountUnlock ?? mailLimiter,
      signInLink: options.rateLimiters?.signInLink ?? mailLimiter,
      signInCode: options.rateLimiters?.signInCode ?? mailLimiter,
    };
    this.#otp = options.otp
      ? new EmailOtpService({
          store: options.otp.store,
          digits: options.otp.digits,
          ttlMs: options.otp.ttlMs,
          maxAttempts: options.otp.maxAttempts,
          clock: options.clock,
        })
      : undefined;
    this.#lockout = options.lockout;
    this.#enforce = enforces(options.protectionMode, "IdentityService");
    this.#onEvent = options.onEvent;
    this.#legacyVerifiers = options.legacyVerifiers?.length
      ? options.legacyVerifiers
      : undefined;
    this.#failedSignInFloorMs = nonNegativeMs(
      "failedSignInFloorMs",
      options.failedSignInFloorMs ?? DEFAULT_FAILED_SIGN_IN_FLOOR_MS,
    );
    this.#sleep = options.sleep ?? delay;
    this.#resolveUnknownIdentifier = options.resolveUnknownIdentifier;
  }

  /**
   * Create a user with a hashed password. `profile` is your app's own fields.
   *
   * @throws {IdentityError} `weak_password` when `password` fails the password
   * policy — including the 8–256 character defaults that apply when
   * {@link IdentityServiceOptions.passwordPolicy} is omitted, and a non-string
   * password (the hash would `String`-coerce it).
   */
  async signUp(input: {
    password: string;
    profile: Record<string, unknown>;
  }): Promise<U> {
    await assertPasswordPolicy(input.password, this.#passwordPolicy);
    const credential = await this.#passwords.hash(input.password);
    const user = await this.#users.create(input.profile, credential);
    await this.#emit({ type: "sign_up", userId: user.id });
    return user;
  }

  /**
   * Verify credentials; returns the user, or `null` for an unknown identifier,
   * an account with no password, a wrong password, or (under `"enforce"`) a
   * locked account — don't reveal which. Establishing a session is your app's
   * job — do it on a non-null result.
   *
   * The identifier is trimmed and passed through
   * {@link IdentityServiceOptions.normalizeIdentifier} before anything reads
   * it, and the throttle window is keyed on that form. Without the option the
   * window is keyed on the trimmed identifier's `toLowerCase()` form, so
   * casings that function folds together share one window.
   *
   * Every rejection is held to at least
   * {@link IdentityServiceOptions.failedSignInFloorMs} (250 ms by default),
   * measured from entry, so an unknown identifier, a locked account, a wrong
   * native password, and a wrong password against an imported hash take the
   * same time as long as each finishes under the floor — a branch that runs
   * longer (typically a foreign KDF) stays visible by its excess. A success
   * returns as soon as it is done.
   *
   * With {@link IdentityServiceOptions.resolveUnknownIdentifier} set, an
   * identifier that finds no account is offered to it first; a user it returns
   * signs in, and a refusal is the same `null` an unknown identifier gets.
   *
   * @throws {IdentityError} `rate_limited` (with `retryAfterMs`) when a
   * `rateLimiter` is configured, the identifier's limit is hit, and
   * `protectionMode` is `"enforce"`. Rate-limit rejections throw before the
   * account lookup and are not held to the floor.
   */
  async signIn(input: {
    identifier: string;
    password: string;
  }): Promise<U | null> {
    const startedAt = performance.now();
    const identifier = this.#canonicalIdentifier(input.identifier);
    // Throttle before lookup so 429s don't reveal whether the account exists.
    await this.#throttle(
      "signIn",
      this.#signInWindow(identifier),
      "too many sign-in attempts",
      {
        type: "sign_in.rate_limited",
        identifier,
      },
    );
    // An empty identifier names no account, even one a store keeps under "".
    const user =
      identifier === ""
        ? undefined
        : await this.#users.findByIdentifier(identifier);
    if (!user) {
      return await this.#signInUnknownIdentifier(
        identifier,
        input.password,
        startedAt,
      );
    }
    const lockReported = await this.#reportLock(user.id, identifier);
    if (lockReported && this.#enforce) {
      await this.#equalizeTiming(input.password);
      return await this.#rejectSignIn(startedAt);
    }
    const attempt = this.#signInAttempt(user.id, identifier, lockReported);
    let outcome: AuthenticateOutcome;
    try {
      outcome = await this.#authenticate(user.id, input.password, attempt);
    } catch (error) {
      await attempt.abandon();
      throw error;
    }
    if (outcome === "refused") return await this.#rejectSignIn(startedAt);
    if (outcome !== "authenticated") {
      await this.#emit({
        type: "sign_in.failed",
        identifier,
        reason: outcome,
        userId: user.id,
      });
      if (outcome === "wrong_password") await attempt.fail();
      if (outcome === "not_checked") await attempt.release();
      return await this.#rejectSignIn(startedAt);
    }
    return await this.#completeSignIn(user, identifier);
  }

  async #signInUnknownIdentifier(
    identifier: string,
    password: string,
    startedAt: number,
  ): Promise<U | null> {
    const resolved = await this.#tryResolveUnknownIdentifier(
      identifier,
      password,
    );
    const user =
      resolved !== null &&
      resolved !== NOT_CHECKED &&
      (await this.#bindResolvedUser(resolved, identifier, password));
    if (user) {
      if ((await this.#reportLock(user.id, identifier)) && this.#enforce) {
        await this.#equalizeTiming(password);
        return await this.#rejectSignIn(startedAt);
      }
      return await this.#completeSignIn(user, identifier);
    }
    await this.#equalizeTiming(password);
    await this.#emit({
      type: "sign_in.failed",
      identifier,
      reason: resolved === NOT_CHECKED ? "not_checked" : "unknown_identifier",
    });
    return await this.#rejectSignIn(startedAt);
  }

  async #tryResolveUnknownIdentifier(
    identifier: string,
    password: string,
  ): Promise<U | typeof NOT_CHECKED | null> {
    if (!this.#resolveUnknownIdentifier || identifier === "") return null;
    try {
      return (
        (await this.#resolveUnknownIdentifier({ identifier, password })) ?? null
      );
    } catch (error) {
      if (error instanceof PasswordNotCheckedError) return NOT_CHECKED;
      // Never log the error object: it may echo the submitted password.
      console.error("[@udibo/oauth2] resolveUnknownIdentifier threw");
      return null;
    }
  }

  async #bindResolvedUser(
    resolved: U,
    identifier: string,
    password: string,
  ): Promise<U | null> {
    const found = await this.#users.findByIdentifier(identifier);
    const credential =
      found?.id === resolved.id
        ? await this.#users.getCredential(found.id)
        : undefined;
    if (
      found &&
      credential &&
      (await this.#passwords.verify(password, credential))
    ) {
      return found;
    }
    console.error(
      "[@udibo/oauth2] resolveUnknownIdentifier returned an account the identifier and password do not sign in to; refused",
    );
    return null;
  }

  async #completeSignIn(user: U, identifier: string): Promise<U> {
    await this.#resetThrottle("signIn", this.#signInWindow(identifier));
    if (this.#lockout) await this.#lockout.reset(user.id);
    await this.#emit({
      type: "sign_in.succeeded",
      userId: user.id,
      identifier,
    });
    return user;
  }

  /**
   * Clear the sign-in rate-limit window for one identifier. Call it after a
   * flow that proves account ownership (account unlock, password reset) with
   * each identifier the user signs in with — otherwise the failed attempts
   * that caused the lockout still fill the window and the user's next sign-in
   * is rejected as rate-limited despite being unlocked. No-op without a
   * `rateLimiter`.
   */
  async resetSignInThrottle(identifier: string): Promise<void> {
    await this.#resetThrottle(
      "signIn",
      this.#signInWindow(this.#canonicalIdentifier(identifier)),
    );
  }

  #signInWindow(canonicalIdentifier: string): string {
    return this.#normalizeIdentifier
      ? canonicalIdentifier
      : canonicalIdentifier.toLowerCase();
  }

  #canonicalIdentifier(identifier: string): string {
    const trimmed = identifier.trim();
    return this.#normalizeIdentifier
      ? this.#normalizeIdentifier(trimmed).trim()
      : trimmed;
  }

  /**
   * Resolves with the same `void` whether or not the email maps to a user. If
   * it does, mints a single-use reset token, voiding outstanding ones, and
   * calls `delivery.sendPasswordReset`. Both branches are held to
   * {@link IdentityServiceOptions.failedSignInFloorMs} from the lookup on, so
   * the answer takes the same time as long as minting and delivery finish
   * under it: send from a background queue, and throttle by IP at the route,
   * as for {@link IdentityService.requestSignInLink}. A
   * token store that throws while minting is trapped like a throwing delivery
   * hook: the call still resolves `void`, a `credential_mint.failed` event is
   * emitted, and nothing is sent — so a store outage is not an enumeration
   * oracle through the error either. With a `rateLimiter`,
   * requests throttle per target email, case-folded so casing variants share
   * one window — the check runs before the lookup, so a 429 reveals nothing —
   * and throw {@link IdentityError} `rate_limited` when exceeded; catch it and
   * return your uniform success response. Give it a tighter threshold than
   * sign-in via `rateLimiters.passwordReset`.
   */
  async requestPasswordReset(email: string): Promise<void> {
    const tokens = this.#requireTokens("requestPasswordReset");
    const normalized = email.trim();
    await this.#throttle(
      "passwordReset",
      normalized,
      "too many password reset requests",
      { type: "password_reset.rate_limited", email: normalized },
    );
    const startedAt = performance.now();
    const user = await this.#users.findByEmail(normalized);
    const unmailed = () =>
      this.#emit({ type: "password_reset.requested", email: normalized });
    if (!user) return await this.#holdToFloor(startedAt, unmailed());
    await this.#holdToFloor(
      startedAt,
      this.#trapMintFailure("password_reset", async () => {
        const to = await this.#mailAddress(user);
        if (!to) return await unmailed();
        await this.#issueAndDeliver(tokens, {
          hook: "sendPasswordReset",
          to,
          subject: user.id,
          ttlMs: this.#ttl.passwordReset,
          requested: {
            type: "password_reset.requested",
            email: normalized,
            userId: user.id,
          },
        });
      }),
    );
  }

  /**
   * Consume a reset token, set the new password, and (if a `sessions` service
   * was configured) revoke **all** of the user's sessions via
   * `revokeAllByUser`. Clears any failed-attempt lockout — the emailed token
   * proves the same account ownership the unlock flow does. Returns
   * `{ userId }`, or `null` for an invalid/expired/used token — including one
   * whose address no longer finds this user through
   * {@link IdentityUserStore.findByEmail}, because the account's email moved
   * after the link was mailed. That refusal leaves the token unspent.
   *
   * A reset is the user's "lock everyone else out" action, so the outstanding
   * passwordless credentials for the same account are voided too: sign-in links
   * and, when an `otp` service is configured, the
   * pending sign-in code. Neither can fail the reset: a store that throws is
   * logged and the reset still completes, since the password has already
   * changed by then. Each is voided independently, so one store failing does
   * not keep the other credential alive.
   *
   * The token is consumed **first**, before the password is written, so two
   * concurrent submissions of one link resolve to exactly one `{ userId }` and
   * only that call's password is set — the loser gets `null` and writes
   * nothing. Any failure after that point is reported, never swallowed: a
   * `password_reset.failed` event carrying the `userId` and a reason
   * (`credential_write_failed`, `session_revocation_failed` or
   * `lockout_reset_failed`) fires, no `password_reset.completed` fires, and the
   * error rethrows. Each reason names what already changed and how to finish
   * the reset; see the event's documentation.
   *
   * {@link IdentityUserStore.resetCredential} makes the password write and
   * the revocation one transaction; a configured `sessions` service then runs
   * after the commit and can still report `session_revocation_failed` for the
   * state outside it. `password_reset.completed` carries `sessionsRevoked`, the sum of the
   * counts the store and the `sessions` service reported.
   *
   * @throws {IdentityError} `weak_password` when `password` fails the password
   * policy — including the 8–256 character defaults that apply when
   * {@link IdentityServiceOptions.passwordPolicy} is omitted. The token is left
   * unconsumed, so the user's link still works.
   */
  async resetPassword(input: {
    token: string;
    password: string;
  }): Promise<{ userId: string } | null> {
    const tokens = this.#requireTokens("resetPassword");
    // Check the policy before consuming the single-use token so a weak password
    // doesn't burn the user's reset link.
    await assertPasswordPolicy(input.password, this.#passwordPolicy);
    const consumed = await this.#consumeToken({
      tokens,
      purpose: TokenPurpose.PasswordReset,
      token: input.token,
      failed: () => ({
        type: "password_reset.failed",
        reason: "invalid_token",
      }),
      addressBound: true,
    });
    if (consumed.status !== "success") return null;
    const userId = consumed.resolved.subject;
    let sessionsRevoked = 0;
    await this.#failResetOnThrow(
      userId,
      "credential_write_failed",
      async () => {
        const credential = await this.#passwords.hash(input.password);
        sessionsRevoked = await this.#users.resetCredential(userId, credential);
      },
    );
    await this.#voidPasswordlessCredentials(
      tokens,
      userId,
      emailFromData(consumed.resolved.data),
    );
    const sessions = this.#sessions;
    if (sessions) {
      await this.#failResetOnThrow(
        userId,
        "session_revocation_failed",
        async () => {
          sessionsRevoked += await sessions.revokeAllByUser(userId);
        },
      );
    }
    const lockout = this.#lockout;
    if (lockout) {
      await this.#failResetOnThrow(userId, "lockout_reset_failed", () =>
        lockout.reset(userId),
      );
    }
    await this.#emit({
      type: "password_reset.completed",
      userId,
      sessionsRevoked,
    });
    return { userId };
  }

  async #failResetOnThrow(
    userId: string,
    reason: Exclude<
      Extract<IdentityEvent, { type: "password_reset.failed" }>["reason"],
      "invalid_token"
    >,
    step: () => Promise<unknown>,
  ): Promise<void> {
    try {
      await step();
    } catch (error) {
      await this.#emit({ type: "password_reset.failed", reason, userId });
      throw error;
    }
  }

  /**
   * Mint + deliver an email-verification link for a user. Typically called
   * right after sign-up, or from an authenticated "resend" action — not exposed
   * as an unauthenticated route (you'd be emailing arbitrary user ids). With a
   * `rateLimiter` (or a tighter `rateLimiters.emailVerification`), requests
   * throttle per user and throw {@link IdentityError} `rate_limited` when
   * exceeded — surface it as a friendly cooldown.
   */
  async requestEmailVerification(input: {
    userId: string;
    email: string;
  }): Promise<void> {
    const tokens = this.#requireTokens("requestEmailVerification");
    await this.#throttle(
      "emailVerification",
      input.userId,
      "too many verification email requests",
      {
        type: "email_verification.rate_limited",
        userId: input.userId,
        email: input.email,
      },
    );
    await this.#issueAndDeliver(tokens, {
      hook: "sendEmailVerification",
      to: input.email,
      subject: input.userId,
      ttlMs: this.#ttl.emailVerification,
      requested: {
        type: "email_verification.requested",
        userId: input.userId,
        email: input.email,
      },
    });
  }

  /**
   * Consume a verification token and mark the user's email verified.
   *
   * The token verifies only for a request signed in as the user it was minted
   * for: pass that session's user id as `sessionUserId`. A live token with no
   * session reports `sign-in-required`, and with another user's session
   * `wrong-account`; both leave it unspent and the address unverified.
   *
   * Returns a discriminated {@link VerifyEmailResult} so the UI can tell an
   * **expired** link (offer to resend) from a generically **invalid** one — the
   * `inspect()` distinction, surfaced through the flow. A `valid` token is
   * consumed; a lost race (consumed between inspect and consume) reports
   * `invalid`.
   *
   * The email is marked verified **before** the token is consumed, so a throw
   * from `markEmailVerified` leaves the single-use link unspent and the user
   * can retry with the same link (`markEmailVerified` must be idempotent).
   *
   * The address the token was issued for is passed to
   * {@link IdentityUserStore.markEmailVerified} alongside the user id, so a
   * store that predicates on both never verifies an address the link was not
   * minted for.
   */
  async verifyEmail(input: VerifyEmailInput): Promise<VerifyEmailResult> {
    const tokens = this.#requireTokens("verifyEmail");
    const result = await this.#consumeToken({
      tokens,
      purpose: TokenPurpose.EmailVerification,
      token: input.token,
      failed: (reason) => ({ type: "email_verification.failed", reason }),
      refuse: (subject) => sessionRefusal(input.sessionUserId, subject),
      beforeConsume: (subject, data) =>
        this.#users.markEmailVerified(subject, emailFromData(data)),
    });
    if (result.status !== "success") return result;
    const userId = result.resolved.subject;
    const email = emailFromData(result.resolved.data);
    await this.#emit({
      type: "email_verification.completed",
      userId,
      email,
    });
    return { status: "success", userId, email };
  }

  /**
   * Mint + deliver a single-use account-unlock link after a lockout. Call it
   * with the locked account's email (typically from your `lockout` event
   * handler — the service only knows opaque user ids). Requires `tokens` and
   * a `delivery.sendAccountUnlock` hook to actually send. `email` must be the
   * address stored for the account (what {@link IdentityUserStore.emailOf}
   * returns), never the identifier a `lockout` event carries, and one
   * {@link IdentityUserStore.findByEmail} resolves to `userId`:
   * {@link IdentityService.unlockAccount} refuses the link once it does not.
   * With a `rateLimiter`
   * (or a tighter `rateLimiters.accountUnlock`), requests throttle per user and
   * throw {@link IdentityError} `rate_limited` when exceeded.
   */
  async requestAccountUnlock(input: {
    userId: string;
    email: string;
  }): Promise<void> {
    const tokens = this.#requireTokens("requestAccountUnlock");
    await this.#throttle(
      "accountUnlock",
      input.userId,
      "too many account unlock requests",
      {
        type: "account_unlock.rate_limited",
        userId: input.userId,
        email: input.email,
      },
    );
    await this.#issueAndDeliver(tokens, {
      hook: "sendAccountUnlock",
      to: input.email,
      subject: input.userId,
      ttlMs: this.#ttl.accountUnlock,
      requested: {
        type: "account_unlock.requested",
        userId: input.userId,
        email: input.email,
      },
    });
  }

  /**
   * Consume an unlock token and clear the account's lockout state (failures
   * and lock). The self-service unlock path: the emailed link lands here. A
   * link whose address no longer finds this user through
   * {@link IdentityUserStore.findByEmail} reports `invalid` and stays unspent.
   */
  async unlockAccount(token: string): Promise<UnlockAccountResult> {
    const tokens = this.#requireTokens("unlockAccount");
    const result = await this.#consumeToken({
      tokens,
      purpose: TokenPurpose.AccountUnlock,
      token,
      failed: (reason) => ({ type: "account_unlock.failed", reason }),
      addressBound: true,
    });
    if (result.status !== "success") return result;
    const userId = result.resolved.subject;
    await this.#lockout?.reset(userId);
    await this.#emit({ type: "account_unlock.completed", userId });
    return { status: "success", userId };
  }

  async #getLegacyCredential(userId: string): Promise<string | null> {
    if (!this.#legacyVerifiers) return null;
    return (await this.#users.getLegacyCredential(userId)) ?? null;
  }

  async #tryLegacy(
    verifier: LegacyPasswordVerifier,
    password: string,
    phc: string,
  ): Promise<LegacyCheck> {
    try {
      return (await verifier.verify(password, phc)) ? "verified" : "rejected";
    } catch (error) {
      if (error instanceof PasswordNotCheckedError) return "not_checked";
      // Never log the error object: a BYO verifier may echo the hash or the
      // submitted password in its message. Fail closed.
      console.error(
        `[@udibo/oauth2] legacy password verifier ${verifier.id} threw`,
      );
      return "rejected";
    }
  }

  /**
   * Passwordless request: always resolves with the same `void` result. If the
   * email maps to a user, mints a single-use sign-in token, voiding outstanding
   * ones, and calls
   * `delivery.sendSignInLink`; an unknown email does neither, so the **return
   * value** never reveals whether an account exists.
   * Both branches are held to {@link IdentityServiceOptions.failedSignInFloorMs}
   * from the lookup on, so the answer takes the same time as long as minting
   * and delivery finish under it; time spent above the floor stays visible, so
   * send email from a background queue and apply IP-level throttling at the
   * route. A token store that throws while
   * minting is trapped: the call still resolves `void` and a
   * `credential_mint.failed` event is the only signal, so neither a store nor
   * a mailer outage surfaces as an error on the known branch alone.
   * Throttled per email (case-folded,
   * key `pwless:<email>`) when a `rateLimiter` — or a tighter
   * `rateLimiters.signInLink` — is configured; throws {@link IdentityError}
   * `rate_limited` in enforce mode. Default link lifetime is 15 minutes.
   *
   * Pass `binding` from {@link createSignInLinkBinding} to tie the link to the
   * requesting browser: the token stores it, the link's URL carries it as the
   * {@link SIGN_IN_LINK_BINDING_PARAM} query parameter and the delivery message
   * as `binding`. {@link IdentityService.consumeSignInLink} then redeems the
   * link only given that browser's `nonce`.
   *
   * @throws {TypeError} When `ttlMs` is not a positive number of milliseconds.
   */
  async requestSignInLink(
    email: string,
    options?: { ttlMs?: number; binding?: string },
  ): Promise<void> {
    const tokens = this.#requireTokens("requestSignInLink");
    const ttlMs =
      options?.ttlMs === undefined
        ? this.#ttl.signInLink
        : positiveMs("ttlMs", options.ttlMs);
    const normalized = email.trim();
    await this.#throttle(
      "signInLink",
      normalized,
      "too many sign-in link requests",
      { type: "signin_link.rate_limited", email: normalized },
    );
    const startedAt = performance.now();
    const user = await this.#users.findByEmail(normalized);
    const unmailed = () =>
      this.#emit({ type: "signin_link.requested", email: normalized });
    if (!user) return await this.#holdToFloor(startedAt, unmailed());
    await this.#holdToFloor(
      startedAt,
      this.#trapMintFailure("signin_link", async () => {
        const to = await this.#mailAddress(user);
        if (!to) return await unmailed();
        await this.#issueAndDeliver(tokens, {
          hook: "sendSignInLink",
          to,
          subject: user.id,
          ttlMs,
          requested: {
            type: "signin_link.requested",
            email: normalized,
            userId: user.id,
          },
          binding: options?.binding,
        });
      }),
    );
  }

  /**
   * Consume a sign-in link token (single-use). `success` carries the `userId`
   * to sign in and the `email` the link was sent to; establishing the session — and running your MFA gate first —
   * stays your app's job. So does re-resolving the user: a user deleted or
   * disabled since the link was minted must be treated as `invalid` by your
   * user store, not signed in. `expired` and `invalid` are distinguished so
   * the UI can offer a fresh link. A link whose address no longer finds this
   * user through {@link IdentityUserStore.findByEmail} — the account's email
   * moved after it was mailed — reports `invalid` and stays unspent.
   *
   * A link requested with a `binding` redeems only when `options.nonce` is the
   * nonce that binding was made from; any other nonce, or none, reports
   * `other-browser` and leaves the link unspent. The check runs against the
   * binding stored with the token, so it holds against someone who has the
   * link and sets a nonce of their own. An expired or spent link reports
   * `expired` or `invalid` whatever the nonce.
   */
  async consumeSignInLink(
    token: string,
    options?: ConsumeSignInLinkOptions,
  ): Promise<ConsumeSignInLinkResult> {
    const tokens = this.#requireTokens("consumeSignInLink");
    const result = await this.#consumeToken({
      tokens,
      purpose: TokenPurpose.SignIn,
      token,
      failed: (reason) => ({ type: "signin_link.failed", reason }),
      addressBound: true,
      refuse: (_subject, data) => otherBrowserRefusal(data, options),
    });
    if (result.status === "other-browser") {
      await this.#emit({ type: "signin_link.failed", reason: "other_browser" });
      return result;
    }
    if (result.status !== "success") return result;
    const userId = result.resolved.subject;
    const email = emailFromData(result.resolved.data);
    await this.#emit({ type: "signin_link.consumed", userId });
    return email === undefined
      ? { status: "success", userId }
      : { status: "success", userId, email };
  }

  /**
   * Passwordless request: always resolves with the same `void` result. If the
   * email maps to a user, mints a one-time numeric code (invalidating any
   * outstanding one) and calls `delivery.sendSignInCode`; an unknown email does
   * neither, so the **return value** never reveals whether an account exists.
   * As with {@link IdentityService.requestSignInLink}, both branches are held
   * to {@link IdentityServiceOptions.failedSignInFloorMs}, so send from a
   * background queue and throttle by IP at the route.
   * Requires the `otp` option. Throttled per email (case-folded, key
   * `otp:signin:<email>`, shared with {@link IdentityService.verifySignInCode})
   * when a `rateLimiter` — or a tighter `rateLimiters.signInCode` — is
   * configured; throws {@link IdentityError} `rate_limited` in enforce mode.
   * That is the flow's only throttle, and it runs before the lookup, so a
   * known email can never be rate-limited on a request an unknown one survives.
   * A throwing `sendSignInCode` is trapped like the link hooks (see
   * {@link DeliveryHooks}): that exact code is invalidated — never a newer one a
   * retry may have delivered meanwhile — a `delivery.failed` event is emitted,
   * and the call still resolves `void`, so a mailer outage is not an enumeration
   * oracle either. Nor is an OTP store outage: a throw while minting the code
   * is trapped the same way, with a `credential_mint.failed` event as the only
   * signal.
   */
  async requestSignInCode(email: string): Promise<void> {
    const otp = this.#requireOtp("requestSignInCode");
    const normalized = email.trim();
    await this.#throttle(
      "signInCode",
      normalized,
      "too many sign-in code requests",
      { type: "signin_code.rate_limited", email: normalized },
    );
    const startedAt = performance.now();
    const user = await this.#users.findByEmail(normalized);
    const unmailed = () =>
      this.#emit({ type: "signin_code.requested", email: normalized });
    if (!user) return await this.#holdToFloor(startedAt, unmailed());
    await this.#holdToFloor(
      startedAt,
      this.#trapMintFailure("signin_code", async () => {
        const to = await this.#mailAddress(user);
        if (!to) return await unmailed();
        await otp.request({
          email: to,
          purpose: TokenPurpose.SignIn,
          subject: user.id,
          onDeliver: (code, expiresAt, codeId) =>
            this.#deliverCode(to, code, user.id, expiresAt, codeId),
        });
        await this.#emit({
          type: "signin_code.requested",
          email: normalized,
          userId: user.id,
        });
      }),
    );
  }

  /**
   * Verify a one-time sign-in code. An unknown email performs the same hash
   * work as a known one and reports plain `invalid` — the result is not an
   * enumeration oracle. Wrong tries spend the code's attempt budget and the
   * code is invalidated once it runs out — the result still reads `invalid`;
   * the `signin_code.failed` event carries `locked`. Every invalid result is
   * held to {@link IdentityServiceOptions.failedSignInFloorMs} from the account
   * lookup through that event, covering the stored-address read that only a
   * known account needs. Success consumes the code (single-use), resets the
   * flow's throttle window, and carries the `userId` to sign in — session
   * creation and your MFA gate stay your app's job, as does treating a
   * since-deleted/disabled user as a failed sign-in. A throttle reset that
   * throws is logged and the result is still `success`, since the code is
   * already spent.
   */
  async verifySignInCode(input: {
    email: string;
    code: string;
  }): Promise<VerifySignInCodeResult> {
    const otp = this.#requireOtp("verifySignInCode");
    const email = input.email.trim();
    await this.#throttle(
      "signInCode",
      email,
      "too many sign-in code attempts",
      { type: "signin_code.rate_limited", email },
    );
    const startedAt = performance.now();
    const user = await this.#users.findByEmail(email);
    const codeAddress = user ? await this.#codeAddress(user) : undefined;
    const result = await otp.verify({
      email: codeAddress ?? email,
      purpose: TokenPurpose.SignIn,
      subject: user?.id,
      code: input.code,
    });
    if (!user || codeAddress === undefined) {
      await this.#holdToFloor(
        startedAt,
        this.#emit({
          type: "signin_code.failed",
          email,
          reason: "unknown_email",
        }),
      );
      return { status: "invalid" };
    }
    if (result.status !== "success") {
      await this.#holdToFloor(
        startedAt,
        this.#emit({
          type: "signin_code.failed",
          email,
          reason: result.status,
        }),
      );
      return { status: "invalid" };
    }
    try {
      await this.#resetThrottle("signInCode", email);
    } catch (error) {
      this.#logPersistFailure("sign-in code throttle reset", error);
    }
    await this.#emit({ type: "signin_code.verified", userId: user.id });
    return { status: "success", userId: user.id };
  }

  #throttle(
    purpose: keyof IdentityRateLimiters,
    value: string,
    message: string,
    event: RateLimitedEventInit,
  ): Promise<void> {
    return enforceRateLimit({
      rateLimiter: this.#rateLimiters[purpose],
      key: RATE_KEYS[purpose](value),
      message,
      enforce: this.#enforce,
      event,
      emit: (e) => this.#emit(e),
    });
  }

  async #resetThrottle(
    purpose: keyof IdentityRateLimiters,
    value: string,
  ): Promise<void> {
    await this.#rateLimiters[purpose]?.reset(RATE_KEYS[purpose](value));
  }

  async #equalizeTiming(password: string): Promise<void> {
    await this.#passwords.hash(password);
  }

  async #holdToFloor(startedAt: number, work: Promise<void>): Promise<void> {
    try {
      await work;
    } finally {
      const remaining =
        this.#failedSignInFloorMs - (performance.now() - startedAt);
      if (remaining > 0) await this.#sleep(remaining);
    }
  }

  async #rejectSignIn(startedAt: number): Promise<null> {
    const remaining =
      this.#failedSignInFloorMs - (performance.now() - startedAt);
    if (remaining > 0) await this.#sleep(remaining);
    return null;
  }

  async #reportLock(userId: string, identifier: string): Promise<boolean> {
    if (!this.#lockout) return false;
    const status = await this.#lockout.status(userId);
    if (!status.locked) return false;
    await this.#emitSignInLocked(userId, identifier);
    return true;
  }

  async #emitSignInLocked(userId: string, identifier: string): Promise<void> {
    await this.#emit({
      type: "sign_in.locked",
      userId,
      identifier,
      enforced: this.#enforce,
    });
  }

  #signInAttempt(
    userId: string,
    identifier: string,
    lockReported: boolean,
  ): SignInAttempt {
    const lockout = this.#lockout;
    if (!lockout) {
      return {
        admit: () => Promise.resolve(true),
        fail: () => Promise.resolve(),
        release: () => Promise.resolve(),
        abandon: () => Promise.resolve(),
      };
    }
    let reservation: LockoutFailureResult | undefined;
    const announceLock = async (): Promise<void> => {
      if (reservation) await this.#emitLockout(userId, identifier, reservation);
    };
    return {
      admit: async () => {
        reservation = await lockout.reserveAttempt(userId);
        if (!reservation.locked || reservation.justLocked) return true;
        if (!lockReported) await this.#emitSignInLocked(userId, identifier);
        if (!this.#enforce) return true;
        await lockout.releaseAttempt(userId);
        return false;
      },
      fail: announceLock,
      release: async () => {
        let released: boolean;
        try {
          released = await lockout.releaseAttempt(userId);
        } catch (error) {
          await announceLock();
          throw error;
        }
        if (!released) return await announceLock();
        if (reservation?.justLocked) {
          await this.#announceSurvivingLock(userId, identifier);
        }
      },
      abandon: announceLock,
    };
  }

  async #authenticate(
    userId: string,
    password: string,
    attempt: SignInAttempt,
  ): Promise<AuthenticateOutcome> {
    const credential = await this.#users.getCredential(userId);
    // Native credential is authoritative: only try an imported hash when there
    // is none, so a wrong password can't resurrect a stale one (no downgrade).
    const legacyHash = credential
      ? null
      : await this.#getLegacyCredential(userId);
    if (!credential && !legacyHash) {
      await this.#equalizeTiming(password);
      return "no_password";
    }
    if (!(await attempt.admit())) {
      await this.#equalizeTiming(password);
      return "refused";
    }
    if (credential && (await this.#passwords.verify(password, credential))) {
      return (await this.#rehashCredential(userId, password, credential))
        ? "authenticated"
        : "wrong_password";
    }
    if (!legacyHash) return "wrong_password";
    const verifier = findLegacyVerifier(this.#legacyVerifiers!, legacyHash);
    const check = verifier
      ? await this.#tryLegacy(verifier, password, legacyHash)
      : "rejected";
    if (!verifier || check !== "verified") {
      await this.#equalizeTiming(password);
      return check === "not_checked" ? "not_checked" : "wrong_password";
    }
    return (await this.#upgradeCredential(
      userId,
      password,
      verifier.id,
      legacyHash,
    ))
      ? "authenticated"
      : "wrong_password";
  }

  async #rehashCredential(
    userId: string,
    password: string,
    credential: PasswordCredential,
  ): Promise<boolean> {
    if (!this.#passwords.needsRehash(credential)) return true;
    let replaced: boolean;
    try {
      replaced = await this.#users.replaceCredential(
        userId,
        credential,
        await this.#passwords.hash(password),
      );
    } catch (error) {
      this.#logPersistFailure("password rehash", error);
      return true;
    }
    return replaced || (await this.#verifyCurrentCredential(userId, password));
  }

  async #upgradeCredential(
    userId: string,
    password: string,
    verifierId: string,
    legacyCredential: string,
  ): Promise<boolean> {
    let upgraded: boolean;
    try {
      upgraded = await this.#users.replaceCredential(
        userId,
        undefined,
        await this.#passwords.hash(password),
        { legacyCredential },
      );
    } catch (error) {
      this.#logPersistFailure("upgrade-on-login", error);
      return true;
    }
    if (!upgraded) return await this.#verifyCurrentCredential(userId, password);
    try {
      await this.#users.clearLegacyCredential(userId);
    } catch (error) {
      this.#logPersistFailure("upgrade-on-login", error);
    }
    await this.#emit({ type: "password.upgraded", userId, verifierId });
    return true;
  }

  async #verifyCurrentCredential(
    userId: string,
    password: string,
  ): Promise<boolean> {
    const current = await this.#users.getCredential(userId);
    return (
      current !== undefined && (await this.#passwords.verify(password, current))
    );
  }

  #logPersistFailure(operation: string, error: unknown): void {
    console.error(
      `[@udibo/oauth2] ${operation} persist failed:`,
      error instanceof Error ? error.message : error,
    );
  }

  async #announceSurvivingLock(
    userId: string,
    identifier: string,
  ): Promise<void> {
    const status = await this.#lockout!.status(userId);
    if (!status.locked) return;
    await this.#emitLockout(userId, identifier, {
      failures: status.failures,
      locked: true,
      justLocked: true,
      lockedUntilMs: status.lockedUntilMs,
    });
  }

  async #emitLockout(
    userId: string,
    identifier: string,
    result: LockoutFailureResult,
  ): Promise<void> {
    if (!result.justLocked) return;
    await this.#emit({
      type: "lockout",
      userId,
      identifier,
      failures: result.failures,
      lockedUntilMs: result.lockedUntilMs,
      enforced: this.#enforce,
    });
  }

  async #voidPasswordlessCredentials(
    tokens: TokenFlowService,
    subject: string,
    email: string | undefined,
  ): Promise<void> {
    await logVoidFailure("sign-in links", () =>
      tokens.invalidate(TokenPurpose.SignIn, subject),
    );
    const otp = this.#otp;
    if (email && otp) {
      await logVoidFailure("sign-in code", () =>
        otp.invalidate(email, TokenPurpose.SignIn),
      );
    }
  }

  async #trapMintFailure(
    flow: Extract<IdentityEvent, { type: "credential_mint.failed" }>["flow"],
    mint: () => Promise<void>,
  ): Promise<void> {
    try {
      await mint();
    } catch (error) {
      if (error instanceof IdentityError) throw error;
      const message = error instanceof Error ? error.message : String(error);
      console.error(
        `[@udibo/oauth2] ${flow} request could not mint its credential; ` +
          `nothing was sent:`,
        message,
      );
      await this.#emit({
        type: "credential_mint.failed",
        flow,
        error: message,
      });
    }
  }

  async #issueAndDeliver(
    tokens: TokenFlowService,
    request: TokenDeliveryRequest,
  ): Promise<void> {
    const { token, expiresAtMs: expiresAt } = await tokens.create({
      purpose: DELIVERY_PURPOSES[request.hook],
      subject: request.subject,
      data:
        request.binding === undefined
          ? { email: request.to }
          : { email: request.to, binding: request.binding },
      ttlMs: request.ttlMs,
      invalidateExisting: true,
    });
    await this.#deliver(
      request.hook,
      request.to,
      token,
      request.subject,
      expiresAt,
      request.binding,
    );
    await this.#emit(request.requested);
  }

  async #consumeToken<Refusal extends string = never>(input: {
    tokens: TokenFlowService;
    purpose: string;
    token: string;
    failed: (reason: "expired" | "invalid") => IdentityEvent;
    addressBound?: boolean;
    refuse?: (
      subject: string,
      data?: Record<string, unknown>,
    ) => Refusal | null;
    beforeConsume?: (
      subject: string,
      data?: Record<string, unknown>,
    ) => Promise<void> | void;
  }): Promise<ConsumedToken | { status: Refusal }> {
    const { tokens, purpose, token } = input;
    const status = await tokens.inspect(purpose, token);
    if (status.status === "expired") {
      await this.#emit(input.failed("expired"));
      return { status: "expired" };
    }
    if (
      status.status !== "valid" ||
      (input.addressBound &&
        !(await this.#stillAddressedTo(status.subject, status.data)))
    ) {
      await this.#emit(input.failed("invalid"));
      return { status: "invalid" };
    }
    const refusal = input.refuse?.(status.subject, status.data);
    if (refusal) return { status: refusal };
    await input.beforeConsume?.(status.subject, status.data);
    const resolved = await tokens.consume(purpose, token);
    if (!resolved) {
      await this.#emit(input.failed("invalid"));
      return { status: "invalid" };
    }
    return { status: "success", resolved };
  }

  async #codeAddress(user: U): Promise<string | undefined> {
    try {
      return await this.#mailAddress(user);
    } catch (error) {
      this.#logPersistFailure("stored address lookup", error);
      return undefined;
    }
  }

  async #mailAddress(user: U): Promise<string | undefined> {
    const stored = await this.#users.emailOf(user);
    return typeof stored === "string" && stored.trim() !== ""
      ? stored
      : undefined;
  }

  async #stillAddressedTo(
    subject: string,
    data: Record<string, unknown> | undefined,
  ): Promise<boolean> {
    const email = emailFromData(data);
    if (email === undefined) return true;
    return (await this.#users.findByEmail(email))?.id === subject;
  }

  #emit(event: IdentityEvent): Promise<void> {
    return dispatchIdentityEvent(this.#onEvent, "identity", event);
  }

  #requireTokens(method: string): TokenFlowService {
    if (!this.#tokens) {
      throw new Error(
        `IdentityService.${method}() requires a \`tokens\` option`,
      );
    }
    return this.#tokens;
  }

  #requireOtp(method: string): EmailOtpService {
    if (!this.#otp) {
      throw new Error(`IdentityService.${method}() requires an \`otp\` option`);
    }
    return this.#otp;
  }

  async #deliver(
    hook: TokenDeliveryHook,
    to: string,
    token: Secret,
    subject: string,
    expiresAt: number,
    binding?: string,
  ): Promise<void> {
    const delivery = this.#delivery;
    const send = delivery?.[hook];
    if (!send) return;
    const url = this.#baseUrl
      ? withBinding(URL_BUILDERS[hook](this.#baseUrl, token), binding)
      : undefined;
    const message: DeliveryMessage = {
      to,
      url,
      token,
      subject,
      expiresAtMs: expiresAt,
    };
    if (binding !== undefined) message.binding = binding;
    await this.#trapDeliveryFailure(
      hook,
      () => send.call(delivery, message),
      async () => {
        await this.#tokens?.consume(DELIVERY_PURPOSES[hook], token.expose());
      },
    );
  }

  async #deliverCode(
    to: string,
    code: Secret,
    subject: string,
    expiresAt: number,
    codeId: string,
  ): Promise<void> {
    const delivery = this.#delivery;
    const send = delivery?.sendSignInCode;
    if (!send) return;
    await this.#trapDeliveryFailure(
      "sendSignInCode",
      () => send.call(delivery, { to, code, subject, expiresAtMs: expiresAt }),
      async () => {
        await this.#otp?.invalidateCode(codeId);
      },
    );
  }

  async #trapDeliveryFailure(
    hook: keyof DeliveryHooks,
    send: () => Promise<void> | void,
    invalidate: () => Promise<void>,
  ): Promise<void> {
    try {
      await send();
      return;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const invalidated = await this.#invalidateAfterFailedDelivery(
        hook,
        invalidate,
        message,
      );
      await this.#emit({
        type: "delivery.failed",
        hook,
        invalidated,
        error: message,
      });
    }
  }

  async #invalidateAfterFailedDelivery(
    hook: keyof DeliveryHooks,
    invalidate: () => Promise<void>,
    message: string,
  ): Promise<boolean> {
    try {
      await invalidate();
      console.error(
        `[@udibo/oauth2] delivery hook ${hook} failed; minted credential invalidated:`,
        message,
      );
      return true;
    } catch (error) {
      console.error(
        `[@udibo/oauth2] delivery hook ${hook} failed AND the minted ` +
          `credential could not be invalidated — it stays live until it ` +
          `expires. Send failure:`,
        message,
        "Invalidation failure:",
        error instanceof Error ? error.message : error,
      );
      return false;
    }
  }
}

const URL_BUILDERS = {
  sendPasswordReset: buildResetUrl,
  sendAccountUnlock: buildUnlockUrl,
  sendEmailVerification: buildVerificationUrl,
  sendSignInLink: buildSignInUrl,
} as const;

const DELIVERY_PURPOSES = {
  sendPasswordReset: TokenPurpose.PasswordReset,
  sendAccountUnlock: TokenPurpose.AccountUnlock,
  sendEmailVerification: TokenPurpose.EmailVerification,
  sendSignInLink: TokenPurpose.SignIn,
} as const;

async function logVoidFailure(
  credential: string,
  invalidate: () => Promise<unknown>,
): Promise<void> {
  try {
    await invalidate();
  } catch (error) {
    console.error(
      `[@udibo/oauth2] resetPassword could not void the outstanding ` +
        `${credential}, usable until expiry:`,
      error instanceof Error ? error.message : error,
    );
  }
}

function withBinding(url: string, binding: string | undefined): string {
  if (binding === undefined) return url;
  const bound = new URL(url);
  bound.searchParams.set(SIGN_IN_LINK_BINDING_PARAM, binding);
  return bound.toString();
}

function otherBrowserRefusal(
  data: Record<string, unknown> | undefined,
  options: ConsumeSignInLinkOptions | undefined,
): "other-browser" | null {
  const binding = data?.binding;
  if (typeof binding !== "string") {
    return options?.requireBinding ? "other-browser" : null;
  }
  return verifySignInLinkBinding(options?.nonce, binding)
    ? null
    : "other-browser";
}

function emailFromData(
  data: Record<string, unknown> | undefined,
): string | undefined {
  const email = data?.email;
  return typeof email === "string" ? email : undefined;
}
