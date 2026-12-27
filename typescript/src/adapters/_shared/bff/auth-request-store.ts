import { Secret } from "../../../models/secret.ts";
/** Pending sign-ins, independent of the HTTP adapter. @module */
import type { Cookies } from "./http.ts";
import { type Clock, systemClock } from "../../../utils/clock.ts";

import {
  type AuthRequestRecord,
  type AuthRequestStorage,
  restoreAuthRequestRecord,
  type StoredAuthRequestRecord,
  storedAuthRequestRecord,
} from "../../../client/mod.ts";
import { sealJson, unsealJson } from "../../../utils/crypto.ts";
import {
  assertKeyContext,
  AUTH_REQUEST_COOKIE_KEY_INFO,
  deriveCookieKey,
} from "./_cookie-keys.ts";
import {
  resolveCookieName,
  resolvePrefixConstrainedAttributes,
} from "./cookie-prefix.ts";

/**
 * Cookie attributes for the pending-authorization cookie.
 *
 * The **default** name is prefix-aware: it carries `__Host-` only when every
 * attribute that prefix requires holds, and falls back to the bare name
 * otherwise. An **explicit** {@link name} whose prefix contradicts the other
 * attributes throws from the {@link EncryptedCookieAuthRequestStorage}
 * constructor instead of emitting a cookie every browser silently drops.
 */
export interface AuthRequestCookieOptions {
  /**
   * Cookie name. Defaults to `"__Host-oauth2_auth_request"` when the other
   * options satisfy that prefix — {@link secure} on, {@link path} `"/"`, and no
   * {@link domain} — and to `"oauth2_auth_request"` otherwise, because a
   * browser rejects a `__Host-` cookie that breaks any of them.
   *
   * Setting this explicitly to a `__Host-` or `__Secure-` prefixed name throws
   * when the other options contradict the prefix. Prefixes are matched
   * case-insensitively, as browsers match them.
   */
  name?: string;
  /**
   * Cookie path. Defaults to `"/"`. Any other value drops the default
   * `__Host-` prefix, which requires `Path=/`.
   */
  path?: string;
  /**
   * Marks the cookie Secure. Defaults to `true`. Turning it off — as local
   * plain-HTTP development needs — drops the default `__Host-` prefix, which
   * requires `Secure`.
   */
  secure?: boolean;
  /**
   * `SameSite` policy. Defaults to `"Lax"`, which is the strictest value that
   * still survives the identity provider's redirect back to the callback —
   * `"Strict"` withholds the cookie on that navigation and every sign-in
   * fails.
   *
   * `"None"` requires {@link AuthRequestCookieOptions.secure}; the constructor
   * throws on the combination rather than emitting a cookie every modern
   * browser silently drops.
   */
  sameSite?: "Strict" | "Lax" | "None";
  /**
   * Optional cookie domain. Omitting it (the default) keeps the cookie
   * host-bound; setting it drops the default `__Host-` prefix, which forbids
   * `Domain`.
   */
  domain?: string;
}

/** Options for {@link EncryptedCookieAuthRequestStorage}. */
export interface EncryptedCookieAuthRequestStorageOptions {
  /**
   * Secret the AES-256 key is derived from; at least 32 bytes. Reuse the
   * secret across instances so any of them can unseal a cookie another sealed.
   *
   * Do not share a secret across apps or deployments: give each a secret of
   * its own, and set {@linkcode keyContext} as well. With no `keyContext`,
   * nothing in a sealed cookie binds it to the app that sealed it, so two apps
   * that share a secret can open each other's pending sign-ins. Sharing
   * one with {@link EncryptedCookieSessionStore} does not let either store open
   * the other's cookies: each derives its key with HKDF-SHA-256 under its own
   * label.
   */
  secret: string;
  /**
   * A value unique to the app or deployment this storage serves, such as its
   * client id or origin, bound into the key it derives. A storage opens only
   * cookies sealed under the same secret **and** the same `keyContext`, so a
   * pending sign-in copied from another app is refused even when the two were
   * given one secret by mistake. It is not a secret and does not replace a
   * secret of the app's own.
   *
   * Recommended. Every instance of one app must pass the same value. Setting,
   * changing or removing it stops cookies sealed before from opening, so
   * sign-ins in flight at that moment fail with `unknown state parameter` and
   * have to be started again. Left unset, the key is derived from the secret
   * and the storage's label alone. Must be a non-empty, well-formed
   * Unicode string short enough for the key derivation (about 970 bytes as
   * UTF-8).
   */
  keyContext?: string;
  /** Cookie attribute overrides. */
  cookie?: AuthRequestCookieOptions;
  /**
   * How long a pending request stays valid, in ms. Also the cookie's
   * `Max-Age`. Defaults to 10 minutes, matching the client's
   * `authRequestTtlMs` default.
   */
  ttlMs?: number;
  /**
   * How many pending requests the cookie carries at once. A second sign-in
   * started in another tab would otherwise evict the first, so its callback
   * would fail. Defaults to 3; the oldest is dropped beyond that, and also
   * whenever keeping it would push the sealed cookie past what every browser
   * stores (about 4 KB), since a browser silently drops an oversized cookie
   * and every pending sign-in in it with it. The sign-in being started is
   * never the one dropped. Must be a positive integer.
   */
  maxPending?: number;
  /** Time source for record expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

const BASE_NAME = "oauth2_auth_request";
const DEFAULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_MAX_PENDING = 3;
// RFC 6265 §6.1 only guarantees 4096 bytes per cookie, attributes included.
const MAX_COOKIE_NAME_VALUE_BYTES = 3900;

interface PendingRequests {
  [state: string]: AuthRequestRecord;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cookieAttributes(
  options: AuthRequestCookieOptions | undefined,
  maxAgeSeconds?: number,
) {
  const { secure, path, domain } = resolvePrefixConstrainedAttributes(options);
  return {
    path,
    secure,
    httpOnly: true,
    sameSite: options?.sameSite ?? ("Lax" as const),
    ...(domain ? { domain } : {}),
    ...(maxAgeSeconds === undefined ? {} : { maxAge: maxAgeSeconds }),
  };
}

/** The encrypted records are scoped to one browser. */
export class PendingSignIns<C> {
  readonly #cookies: Cookies<C>;
  readonly #clock: Clock;
  readonly #cookie: AuthRequestCookieOptions | undefined;
  readonly #secret: Secret;
  readonly #keyContext: string | undefined;
  readonly #name: string;
  readonly #ttlMs: number;
  readonly #maxPending: number;
  #keyPromise: Promise<CryptoKey> | undefined;

  /**
   * Resolves and validates the cookie name up front; the AES key is derived
   * lazily on the first request that touches the cookie.
   *
   * @throws {Error} When an explicit {@link AuthRequestCookieOptions.name}
   * carries a `__Host-`/`__Secure-` prefix the other cookie options contradict,
   * when {@link AuthRequestCookieOptions.sameSite} is `"None"` without
   * {@link AuthRequestCookieOptions.secure}, or when
   * {@link EncryptedCookieAuthRequestStorageOptions.keyContext} is empty,
   * ill-formed Unicode or too long.
   * @throws {RangeError} When
   * {@link EncryptedCookieAuthRequestStorageOptions.maxPending} is not a
   * positive integer.
   */
  constructor(
    options: EncryptedCookieAuthRequestStorageOptions,
    cookies: Cookies<C>,
  ) {
    this.#cookies = cookies;
    this.#clock = options.clock ?? systemClock;
    this.#cookie = options.cookie;
    this.#secret = new Secret(options.secret);
    assertKeyContext(options.keyContext, AUTH_REQUEST_COOKIE_KEY_INFO);
    this.#keyContext = options.keyContext;
    this.#name = resolveCookieName({
      name: options.cookie?.name,
      base: BASE_NAME,
      attributes: resolvePrefixConstrainedAttributes(options.cookie),
      consequence:
        "the pending request would be lost and every callback would fail " +
        "with an unknown state parameter",
    });
    this.#ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.#maxPending = options.maxPending ?? DEFAULT_MAX_PENDING;
    if (!(Number.isInteger(this.#maxPending) && this.#maxPending > 0)) {
      throw new RangeError(
        "EncryptedCookieAuthRequestStorage maxPending must be a positive " +
          `integer, got ${this.#maxPending}.`,
      );
    }
  }

  #key(): Promise<CryptoKey> {
    return (this.#keyPromise ??= deriveCookieKey(
      this.#secret.expose(),
      AUTH_REQUEST_COOKIE_KEY_INFO,
      this.#keyContext,
    ));
  }

  async #read(c: C): Promise<PendingRequests> {
    const cookieValue = this.#cookies.readCookie(c, this.#name);
    if (!cookieValue) return {};
    const pending = await unsealJson<unknown>(await this.#key(), cookieValue);
    if (!isObject(pending)) return {};

    const cutoff = this.#clock.now() - this.#ttlMs;
    const records: PendingRequests = {};
    for (const [state, stored] of Object.entries(pending)) {
      if (
        !isObject(stored) ||
        typeof stored.createdAt !== "number" ||
        stored.createdAt <= cutoff
      ) {
        continue;
      }
      try {
        records[state] = restoreAuthRequestRecord(
          stored as unknown as StoredAuthRequestRecord,
        );
      } catch {
        continue;
      }
    }
    return records;
  }

  async #write(c: C, pending: PendingRequests, keep?: string): Promise<void> {
    const entries = Object.entries(pending)
      .sort(
        ([stateA, a], [stateB, b]) =>
          Number(stateB === keep) - Number(stateA === keep) ||
          b.createdAtMs - a.createdAtMs,
      )
      .slice(0, this.#maxPending);

    if (entries.length === 0) {
      this.#clear(c);
      return;
    }

    const key = await this.#key();
    const seal = () =>
      sealJson(
        key,
        Object.fromEntries(
          entries.map(([state, record]) => [
            state,
            storedAuthRequestRecord(record),
          ]),
        ),
      );
    let sealed = await seal();
    while (
      entries.length > 1 &&
      this.#name.length + 1 + sealed.length > MAX_COOKIE_NAME_VALUE_BYTES
    ) {
      entries.pop();
      sealed = await seal();
    }

    this.#cookies.setCookie(
      c,
      this.#name,
      sealed,
      cookieAttributes(this.#cookie, Math.ceil(this.#ttlMs / 1000)),
    );
  }

  #clear(c: C): void {
    this.#cookies.deleteCookie(c, this.#name, cookieAttributes(this.#cookie));
  }

  /** Returns the storage bound to `c`, for the duration of that request. */
  forRequest(c: C): AuthRequestStorage {
    return {
      get: async (state: string): Promise<AuthRequestRecord | null> => {
        const pending = await this.#read(c);
        return Object.hasOwn(pending, state) ? pending[state] : null;
      },
      set: async (state: string, value: AuthRequestRecord): Promise<void> => {
        const pending = await this.#read(c);
        pending[state] = value;
        await this.#write(c, pending, state);
      },
      take: async (state: string): Promise<AuthRequestRecord | null> => {
        const pending = await this.#read(c);
        if (!Object.hasOwn(pending, state)) return null;
        const record = pending[state];
        delete pending[state];
        await this.#write(c, pending);
        return record;
      },
      delete: async (state: string): Promise<void> => {
        const pending = await this.#read(c);
        delete pending[state];
        await this.#write(c, pending);
      },
      clear: (): void => this.#clear(c),
    };
  }
}
