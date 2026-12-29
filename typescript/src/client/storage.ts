/**
 * Storage interfaces used by `DirectClient`. A `BffClient` holds no
 * tokens, so none of this applies to it.
 *
 * The client keeps three pieces of mutable state across calls:
 * - the current token bundle (access token, expiry, scope, id token),
 * - the refresh token, in its own store so it can persist somewhere the
 *   access token does not,
 * - a short-lived auth-request map (`state` → `{ codeVerifier, returnTo, … }`)
 *   used to correlate an authorize redirect with its callback.
 *
 * The implementations here are in-memory and live only for the process / tab
 * lifetime. In a browser document `DirectClient` keeps the token bundle and
 * refresh token in them by default and its auth-request map in
 * `sessionStorage`. A browser app that must stay signed in across reloads
 * passes `IndexedDBRefreshTokenStorage` for the refresh token and keeps the
 * access token in memory. Outside a browser only the token bundle has a
 * default: a sign-in requires the auth-request and refresh-token storage to be
 * passed, these memory ones only for a single process, tests and local
 * development.
 *
 * @module
 */

import { rejectLegacyTime } from "../utils/_time-options.ts";
import { Secret } from "../models/secret.ts";
import { type Clock, systemClock } from "../utils/clock.ts";

/** The set of fields the client persists as one logical unit. */
export interface TokenBundle {
  /** The current access token. */
  accessToken: Secret;
  /** When the access token expires (epoch ms). */
  accessTokenExpiresAtMs?: number;
  /** The scope granted to this token, space-delimited. */
  scope?: string;
  /** `DPoP` when the token is bound to the client's DPoP key, else `Bearer`. */
  tokenType: "Bearer" | "DPoP";
  /** Optional OIDC ID token string, verified when the token response was accepted. */
  idToken?: Secret;
}

/** Persists the current token bundle (access token, expiry, scope, id_token). */
export interface TokenStorage {
  /** Returns the stored bundle, or `null` when none has been persisted. */
  get(): Promise<TokenBundle | null> | TokenBundle | null;
  /** Replaces the stored bundle with {@linkcode value}. */
  set(value: TokenBundle): Promise<void> | void;
  /** Discards the stored bundle. */
  clear(): Promise<void> | void;
}

/**
 * Persists the refresh token independently from the access token, so it can
 * outlive a reload (IndexedDB, a Web Worker, a server-side session) while the
 * short-lived access token stays wherever {@link TokenStorage} keeps it.
 */
export interface RefreshTokenStorage {
  /** Returns the stored refresh token, or `null` when none has been persisted. */
  get(): Promise<Secret | null> | Secret | null;
  /** Replaces the stored refresh token with {@linkcode value}. */
  set(value: Secret): Promise<void> | void;
  /** Discards the stored refresh token. */
  clear(): Promise<void> | void;
}

/** Correlates an authorize redirect with its callback. */
export interface AuthRequestRecord {
  /** PKCE code verifier paired with the `code_challenge` sent to authorize. */
  codeVerifier: Secret;
  /** Application URL to navigate to after the callback completes. */
  returnTo?: string;
  /** Scope requested for this authorization, space-delimited. */
  scope?: string;
  /**
   * The `max_age` the authorize request carried, in seconds, or `null` when
   * it carried none. `HonoBff` records it at `/auth/login` and checks the ID
   * token's `auth_time` against it at `/auth/callback`, whichever instance
   * serves either one. Absent on a record from a release that did not record
   * it; the callback then falls back to its own pinned `max_age`. A storage
   * must return `null` as `null`, not as an absent field, and a number as a
   * number: the callback refuses any other value with `login_required`.
   */
  maxAgeSeconds?: number | null;
  /**
   * Whether the browser chose this request's `scope` (`HonoBff`'s
   * `forwardedParams` names `scope`). When it did and {@link maxAgeSeconds} is set,
   * the callback refuses a token response without an ID token, because a
   * scope without `openid` would otherwise skip the `auth_time` check.
   * Recorded alongside {@link maxAgeSeconds}; the callback reads any value other than
   * `false` as `true`.
   */
  scopeForwarded?: boolean;
  /**
   * The session `HonoBff` (in `sessionMode: "own"`) found in the browser at
   * `/auth/login`: its session-store cookie value. `/auth/callback` ends that
   * session when it opens the new one, even if the browser does not send its
   * session cookie on the return from the authorization server. It is a
   * session credential: keep it in process memory or a sealed cookie, as the
   * shipped storages do, or encrypt it at rest, and never log it. Return it
   * as stored. Absent when `HonoBff` recorded none.
   */
  replacesSession?: Secret;
  /** When the request was created (epoch ms), used for TTL expiry. */
  createdAtMs: number;
}

/**
 * Short-lived map from the authorization request `state` parameter to the
 * PKCE verifier / `returnTo` / scope it was built with. Must survive the
 * authorize-redirect round-trip but must not outlive the tab, and must
 * never contain access or refresh tokens.
 */
export interface AuthRequestStorage {
  /**
   * Returns the record for {@linkcode state}, or `null` if absent. An
   * implementation may also return `null` for, and prune, a record it deems
   * expired; `DirectClient` separately rejects one older than its
   * `authRequestTtlMs`.
   */
  get(
    state: string,
  ): Promise<AuthRequestRecord | null> | AuthRequestRecord | null;
  /** Stores {@linkcode value} under {@linkcode state} before the authorize redirect. */
  set(state: string, value: AuthRequestRecord): Promise<void> | void;
  /**
   * Returns the record for {@linkcode state} and removes it in one atomic
   * step, or `null` if absent. `DirectClient` claims the record this way
   * before it calls the token endpoint, so of two callbacks racing on one
   * `state` only one reaches it. Implement it with the backing store's own
   * atomic primitive (`GETDEL`, `DELETE … RETURNING`) whenever the store is
   * shared between processes or requests, and check it with
   * `runAuthRequestStorageContractTests` from `@udibo/oauth2/testing/contract`.
   */
  take(
    state: string,
  ): Promise<AuthRequestRecord | null> | AuthRequestRecord | null;
  /** Removes one entry — a claimed or stale one. */
  delete(state: string): Promise<void> | void;
  /**
   * Removes every entry. `DirectClient` calls it whenever it clears its
   * session — on sign-out, and when a refresh finds the grant dead. A store
   * shared between users may scope it instead, removing only expired records,
   * so that one user's sign-out does not cancel another user's sign-in still
   * in progress; register such a store with the contract suite's
   * `clear: "scoped"`.
   */
  clear(): Promise<void> | void;
}

/** Default in-memory {@link TokenStorage}. Data is lost when the process exits. */
export class MemoryTokenStorage implements TokenStorage {
  #bundle: TokenBundle | null = null;
  /** Returns the in-memory bundle, or `null` if none has been set. */
  get(): TokenBundle | null {
    return this.#bundle;
  }
  /** Replaces the in-memory bundle with {@linkcode value}. */
  set(value: TokenBundle): void {
    this.#bundle = value;
  }
  /** Discards the in-memory bundle. */
  clear(): void {
    this.#bundle = null;
  }
}

/**
 * In-memory {@link RefreshTokenStorage}: `DirectClient`'s default in a browser
 * document, and an explicit choice elsewhere for a single process, tests and
 * local development. Data is lost when the process exits.
 */
export class MemoryRefreshTokenStorage implements RefreshTokenStorage {
  #token: Secret | null = null;
  /** Returns the in-memory refresh token, or `null` if none has been set. */
  get(): Secret | null {
    return this.#token;
  }
  /** Replaces the in-memory refresh token with {@linkcode value}. */
  set(value: Secret): void {
    this.#token = value;
  }
  /** Discards the in-memory refresh token. */
  clear(): void {
    this.#token = null;
  }
}

/** Options for {@link MemoryAuthRequestStorage}. */
export interface MemoryAuthRequestStorageOptions {
  /**
   * Age past which a record is pruned the next time any record is written,
   * in ms. Defaults to 10 minutes; `Infinity` never prunes.
   */
  ttlMs?: number;
  /**
   * Most records held at once. A write beyond it evicts the oldest-written
   * record, so a flood of sign-in starts that never reach the callback cannot
   * grow the process without bound — at the cost of failing each evicted
   * sign-in with an unknown `state`. Defaults to 1000; `Infinity` never
   * evicts by count.
   */
  maxEntries?: number;
  /** Time source for record expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

const DEFAULT_MAX_AUTH_REQUESTS = 1000;

/**
 * In-memory {@link AuthRequestStorage} for a single process, tests and local
 * development; `DirectClient` falls back to it only in a browser document
 * without `sessionStorage`. Data is lost when the process exits. Every write prunes
 * records older than {@link MemoryAuthRequestStorageOptions.ttlMs}, then
 * evicts the oldest-written records beyond
 * {@link MemoryAuthRequestStorageOptions.maxEntries}, so neither logins that
 * never return to the callback nor an anonymous burst of sign-in starts can
 * grow a long-running server without bound. A deployment with more than one
 * instance, or more pending sign-ins than the cap, needs storage every
 * instance shares instead.
 */
export class MemoryAuthRequestStorage implements AuthRequestStorage {
  readonly #clock: Clock;
  #records = new Map<string, AuthRequestRecord>();
  readonly #ttlMs: number;
  readonly #maxEntries: number;

  /**
   * Configures the pruning TTL (10 minutes by default) and the record cap
   * (1000 by default).
   *
   * @throws {RangeError} When `maxEntries` is neither a positive integer nor
   * `Infinity`.
   */
  constructor(options: MemoryAuthRequestStorageOptions = {}) {
    this.#ttlMs = options.ttlMs ?? 10 * 60 * 1000;
    this.#clock = options.clock ?? systemClock;
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_AUTH_REQUESTS;
    if (
      this.#maxEntries !== Infinity &&
      !(Number.isInteger(this.#maxEntries) && this.#maxEntries > 0)
    ) {
      throw new RangeError(
        "MemoryAuthRequestStorage maxEntries must be a positive integer or " +
          `Infinity, got ${this.#maxEntries}.`,
      );
    }
  }

  /** Returns the record for {@linkcode state}, or `null` if none is stored. */
  get(state: string): AuthRequestRecord | null {
    return this.#records.get(state) ?? null;
  }
  /** Returns and removes the record for {@linkcode state} in one step. */
  take(state: string): AuthRequestRecord | null {
    const record = this.#records.get(state) ?? null;
    this.#records.delete(state);
    return record;
  }
  /**
   * Stores {@linkcode value} under {@linkcode state}, first pruning records
   * past the TTL, then evicting the oldest-written records beyond
   * `maxEntries`. Pruning walks records oldest-write-first and stops at the
   * first one inside the TTL, so it assumes each `createdAtMs` is the time of
   * its write, as `DirectClient.login` sets it.
   */
  set(state: string, value: AuthRequestRecord): void {
    this.#pruneExpired();
    this.#records.delete(state);
    this.#records.set(state, value);
    this.#evictOverflow();
  }
  /** Removes the record for {@linkcode state}. */
  delete(state: string): void {
    this.#records.delete(state);
  }
  /** Removes every stored record. */
  clear(): void {
    this.#records.clear();
  }

  #evictOverflow(): void {
    for (const state of this.#records.keys()) {
      if (this.#records.size <= this.#maxEntries) return;
      this.#records.delete(state);
    }
  }

  #pruneExpired(): void {
    if (this.#ttlMs === Infinity) return;
    const cutoff = this.#clock.now() - this.#ttlMs;
    for (const [state, record] of this.#records) {
      if (record.createdAtMs >= cutoff) return;
      this.#records.delete(state);
    }
  }
}

/**
 * A {@linkcode TokenBundle} with its secrets as plain strings, for a storage
 * that writes it somewhere that keeps only data, such as JSON.
 */
export interface StoredTokenBundle extends Omit<
  TokenBundle,
  "accessToken" | "idToken" | "accessTokenExpiresAtMs"
> {
  /** Unix milliseconds, retained for stored bundles. */
  accessTokenExpiresAt?: number;
  /** The access token's value. */
  accessToken: string;
  /** The ID token's value. */
  idToken?: string;
}

/**
 * Exposes a bundle's secrets for a storage to write. `JSON.stringify` on a
 * {@linkcode TokenBundle} itself writes `[REDACTED]` in their place.
 *
 * @example
 * ```ts
 * import { storedTokenBundle, type TokenBundle } from "@udibo/oauth2/client";
 *
 * declare const bundle: TokenBundle;
 * localStorage.setItem("tokens", JSON.stringify(storedTokenBundle(bundle)));
 * ```
 */
export function storedTokenBundle(bundle: TokenBundle): StoredTokenBundle {
  rejectLegacyTime(bundle, "accessTokenExpiresAt", "Ms");
  const { accessTokenExpiresAtMs, ...rest } = bundle;
  const stored: StoredTokenBundle = {
    ...rest,
    ...("accessTokenExpiresAtMs" in bundle
      ? { accessTokenExpiresAt: accessTokenExpiresAtMs }
      : {}),
    accessToken: bundle.accessToken.expose(),
    idToken: undefined,
  };
  if (bundle.idToken === undefined) delete stored.idToken;
  else stored.idToken = bundle.idToken.expose();
  return stored;
}

/**
 * Wraps a stored bundle's secrets again, the reverse of
 * {@linkcode storedTokenBundle}.
 *
 * @throws {TypeError} When a secret field is not a string, or is the
 * placeholder a bundle written without {@linkcode storedTokenBundle} holds.
 *
 * @example
 * ```ts
 * import { restoreTokenBundle, type StoredTokenBundle } from "@udibo/oauth2/client";
 *
 * const raw = localStorage.getItem("tokens");
 * const bundle = raw
 *   ? restoreTokenBundle(JSON.parse(raw) as StoredTokenBundle)
 *   : null;
 * ```
 */
export function restoreTokenBundle(stored: StoredTokenBundle): TokenBundle {
  const { accessTokenExpiresAt, ...rest } = stored;
  const bundle: TokenBundle = {
    ...rest,
    ...("accessTokenExpiresAt" in stored
      ? { accessTokenExpiresAtMs: accessTokenExpiresAt }
      : {}),
    accessToken: new Secret(stored.accessToken),
    idToken: undefined,
  };
  if (stored.idToken === undefined) delete bundle.idToken;
  else bundle.idToken = new Secret(stored.idToken);
  return bundle;
}

/**
 * An {@linkcode AuthRequestRecord} with its secrets as plain strings, for a
 * storage that writes it somewhere that keeps only data, such as JSON.
 */
export interface StoredAuthRequestRecord extends Omit<
  AuthRequestRecord,
  "codeVerifier" | "replacesSession" | "maxAgeSeconds" | "createdAtMs"
> {
  /** Unix milliseconds at the start of the request. */
  createdAt: number;
  /** Requested maximum authentication age in seconds. */
  maxAge?: number | null;
  /** The PKCE code verifier's value. */
  codeVerifier: string;
  /** The replaced session's value. */
  replacesSession?: string;
}

/**
 * Exposes a record's secrets for a storage to write. `JSON.stringify` on an
 * {@linkcode AuthRequestRecord} itself writes `[REDACTED]` in their place.
 *
 * @example
 * ```ts
 * import {
 *   type AuthRequestRecord,
 *   storedAuthRequestRecord,
 * } from "@udibo/oauth2/client";
 *
 * declare const record: AuthRequestRecord;
 * sessionStorage.setItem("req", JSON.stringify(storedAuthRequestRecord(record)));
 * ```
 */
export function storedAuthRequestRecord(
  record: AuthRequestRecord,
): StoredAuthRequestRecord {
  rejectLegacyTime(record, "createdAt", "Ms");
  rejectLegacyTime(record, "maxAge");
  const { createdAtMs, maxAgeSeconds, ...rest } = record;
  const stored: StoredAuthRequestRecord = {
    ...rest,
    createdAt: createdAtMs,
    ...("maxAgeSeconds" in record ? { maxAge: maxAgeSeconds } : {}),
    codeVerifier: record.codeVerifier.expose(),
    replacesSession: undefined,
  };
  if (record.replacesSession === undefined) delete stored.replacesSession;
  else stored.replacesSession = record.replacesSession.expose();
  return stored;
}

/**
 * Wraps a stored record's secrets again, the reverse of
 * {@linkcode storedAuthRequestRecord}.
 *
 * @throws {TypeError} When a secret field is not a string, or is the
 * placeholder a record written without {@linkcode storedAuthRequestRecord}
 * holds.
 *
 * @example
 * ```ts
 * import {
 *   restoreAuthRequestRecord,
 *   type StoredAuthRequestRecord,
 * } from "@udibo/oauth2/client";
 *
 * const raw = sessionStorage.getItem("req");
 * const record = raw
 *   ? restoreAuthRequestRecord(JSON.parse(raw) as StoredAuthRequestRecord)
 *   : null;
 * ```
 */
export function restoreAuthRequestRecord(
  stored: StoredAuthRequestRecord,
): AuthRequestRecord {
  const { createdAt, maxAge, ...rest } = stored;
  const record: AuthRequestRecord = {
    ...rest,
    createdAtMs: createdAt,
    ...("maxAge" in stored ? { maxAgeSeconds: maxAge } : {}),
    codeVerifier: new Secret(stored.codeVerifier),
    replacesSession: undefined,
  };
  if (stored.replacesSession === undefined) delete record.replacesSession;
  else record.replacesSession = new Secret(stored.replacesSession);
  return record;
}
