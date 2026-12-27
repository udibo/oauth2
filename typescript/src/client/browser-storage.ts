/**
 * Browser-storage implementations of {@link RefreshTokenStorage} and
 * {@link AuthRequestStorage}.
 *
 * Both are **SSR-safe**: construction touches no browser API, and each method
 * checks for `indexedDB` / `sessionStorage` when it runs. Where the API is
 * missing the call is a no-op (`get` returns `null`, `set`/`clear` do
 * nothing), so the same instance works once the code runs in a browser.
 *
 * @module
 */

import { Secret } from "../models/secret.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
import {
  type AuthRequestRecord,
  type AuthRequestStorage,
  type RefreshTokenStorage,
  restoreAuthRequestRecord,
  type StoredAuthRequestRecord,
  storedAuthRequestRecord,
} from "./storage.ts";

/** Options for {@link IndexedDBRefreshTokenStorage}. */
export interface IndexedDBRefreshTokenStorageOptions {
  /**
   * Discriminates this client's refresh token from every other OAuth2
   * client's on the same origin, which all share one IndexedDB namespace.
   * Pass the `client_id` handed to the client; when one client id is
   * registered at more than one issuer, include the issuer too so the two
   * registrations do not share a slot.
   */
  clientId: string;
  /** IndexedDB database name. Defaults to `"@udibo/oauth2"`. */
  databaseName?: string;
  /** Object store name. Defaults to `"refresh-token"`. */
  storeName?: string;
}

/**
 * Refresh token storage backed by IndexedDB.
 *
 * Keeps the refresh token across reloads without putting it in a cookie
 * (sent with every request) or `localStorage`. It is stored in plain text and
 * **is not a defense against XSS**: any script running on the origin can open
 * the same database and read it. Pair it with refresh-token rotation and
 * reuse detection on the authorization server, which limit how long a stolen
 * token stays useful.
 *
 * Every instance needs a
 * {@link IndexedDBRefreshTokenStorageOptions.clientId} — the token is stored
 * under it, so two clients on one origin (two APIs, two issuers) keep
 * separate refresh tokens instead of overwriting each other's.
 *
 * @example
 * ```ts
 * import {
 *   DirectClient,
 *   IndexedDBRefreshTokenStorage,
 * } from "@udibo/oauth2/client";
 *
 * const client = new DirectClient({
 *   clientId: "web-app",
 *   issuer: "https://sso.example",
 *   refreshTokenStorage: new IndexedDBRefreshTokenStorage({
 *     clientId: "web-app",
 *   }),
 * });
 * ```
 */
export class IndexedDBRefreshTokenStorage implements RefreshTokenStorage {
  readonly #databaseName: string;
  readonly #storeName: string;
  readonly #key: string;

  /**
   * Names the slot this instance owns.
   *
   * @param options Must carry `clientId`; `databaseName` and `storeName`
   * isolate further when one client id needs more than one slot.
   * @throws {TypeError} when `clientId` is empty, which would put every
   * client on the origin back in one slot.
   */
  constructor(options: IndexedDBRefreshTokenStorageOptions) {
    if (!options.clientId) {
      throw new TypeError(
        "`clientId` is required so clients on one origin do not share a " +
          "refresh token slot",
      );
    }
    this.#databaseName = options.databaseName ?? "@udibo/oauth2";
    this.#storeName = options.storeName ?? "refresh-token";
    this.#key = options.clientId;
  }

  /**
   * Returns the stored refresh token, or `null` when none is stored or
   * `indexedDB` is unavailable (SSR / non-browser).
   *
   * @throws {DOMException} when IndexedDB rejects the read, or when another
   * open connection (another tab) blocks the store's creation.
   */
  async get(): Promise<Secret | null> {
    const db = await this.#openDb();
    if (!db) return null;
    const value = await new Promise<string | null>((resolve, reject) => {
      const tx = db.transaction(this.#storeName, "readonly");
      const req = tx.objectStore(this.#storeName).get(this.#key);
      req.onsuccess = () => resolve((req.result as string | undefined) ?? null);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
    return value === null ? null : new Secret(value);
  }

  /**
   * Persists {@linkcode value} as the refresh token. A silent no-op when
   * `indexedDB` is unavailable (SSR / non-browser).
   *
   * @throws {DOMException} when IndexedDB rejects the write, or when another
   * open connection (another tab) blocks the store's creation — the token was
   * not persisted.
   */
  async set(value: Secret): Promise<void> {
    const db = await this.#openDb();
    if (!db) return;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(this.#storeName, "readwrite");
      const req = tx
        .objectStore(this.#storeName)
        .put(value.expose(), this.#key);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
    });
  }

  /**
   * Discards the stored refresh token. A silent no-op when `indexedDB` is
   * unavailable (SSR / non-browser).
   *
   * @throws {DOMException} when IndexedDB rejects the delete, or when another
   * open connection (another tab) blocks the store's creation.
   */
  async clear(): Promise<void> {
    const db = await this.#openDb();
    if (!db) return;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(this.#storeName, "readwrite");
      const req = tx.objectStore(this.#storeName).delete(this.#key);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
    });
  }

  async #openDb(): Promise<IDBDatabase | null> {
    if (typeof indexedDB === "undefined") return null;
    const db = await this.#open();
    if (db.objectStoreNames.contains(this.#storeName)) return db;
    const nextVersion = db.version + 1;
    db.close();
    return await this.#open(nextVersion);
  }

  #open(version?: number): Promise<IDBDatabase> {
    return new Promise<IDBDatabase>((resolve, reject) => {
      const req =
        version === undefined
          ? indexedDB.open(this.#databaseName)
          : indexedDB.open(this.#databaseName, version);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.#storeName)) {
          db.createObjectStore(this.#storeName);
        }
      };
      let blocked = false;
      req.onsuccess = () => {
        if (blocked) req.result.close();
        else resolve(req.result);
      };
      req.onerror = () => reject(req.error);
      req.onblocked = () => {
        blocked = true;
        reject(
          new DOMException(
            `opening IndexedDB "${this.#databaseName}" to create its ` +
              `"${this.#storeName}" store was blocked by another open ` +
              `connection, such as another tab`,
            "InvalidStateError",
          ),
        );
      };
    });
  }
}

/** Options for {@link SessionStorageAuthRequestStorage}. */
export interface SessionStorageAuthRequestStorageOptions {
  /** sessionStorage key prefix. Defaults to `"oauth2:auth-req:"`. */
  keyPrefix?: string;
  /**
   * Maximum age of an auth request before it's treated as expired, in ms.
   * Reading an older entry returns `null` and removes it; an entry that is
   * never read again stays until {@link SessionStorageAuthRequestStorage.clear}
   * or the tab closes. Defaults to 10 minutes.
   */
  ttlMs?: number;
  /** Time source for record expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * Auth-request storage backed by `sessionStorage`.
 *
 * Survives the authorize-redirect round-trip (sessionStorage persists
 * across navigations within the same tab) but doesn't outlive the tab,
 * so a forgotten in-flight authorization doesn't leak across browser
 * sessions.
 *
 * Stale entries past {@link SessionStorageAuthRequestStorageOptions.ttlMs}
 * are pruned on read.
 */
export class SessionStorageAuthRequestStorage implements AuthRequestStorage {
  readonly #keyPrefix: string;
  readonly #ttlMs: number;
  readonly #clock: Clock;

  /** Configures the key prefix and TTL; both default per option. */
  constructor(options: SessionStorageAuthRequestStorageOptions = {}) {
    this.#keyPrefix = options.keyPrefix ?? "oauth2:auth-req:";
    this.#ttlMs = options.ttlMs ?? 10 * 60 * 1000;
    this.#clock = options.clock ?? systemClock;
  }

  /**
   * Returns the record for {@linkcode state}, or `null` when it is absent,
   * unparseable, expired past the configured TTL, or `sessionStorage` is
   * unavailable (SSR / non-browser). Expired or unparseable entries are pruned.
   */
  get(state: string): AuthRequestRecord | null {
    const storage = this.#storage();
    if (!storage) return null;
    const raw = storage.getItem(this.#keyPrefix + state);
    if (!raw) return null;
    try {
      const parsed = restoreAuthRequestRecord(
        JSON.parse(raw) as StoredAuthRequestRecord,
      );
      if (this.#clock.now() - parsed.createdAtMs > this.#ttlMs) {
        storage.removeItem(this.#keyPrefix + state);
        return null;
      }
      return parsed;
    } catch {
      storage.removeItem(this.#keyPrefix + state);
      return null;
    }
  }

  /**
   * Returns the record for {@linkcode state} and removes it, under the same
   * rules as {@link get}. `sessionStorage` is synchronous and confined to one
   * tab, so the read and the removal cannot interleave with another caller.
   */
  take(state: string): AuthRequestRecord | null {
    const record = this.get(state);
    this.delete(state);
    return record;
  }

  /**
   * Stores {@linkcode value} under {@linkcode state}. A no-op when
   * `sessionStorage` is unavailable (SSR / non-browser).
   */
  set(state: string, value: AuthRequestRecord): void {
    const storage = this.#storage();
    if (!storage) return;
    storage.setItem(
      this.#keyPrefix + state,
      JSON.stringify(storedAuthRequestRecord(value)),
    );
  }

  /**
   * Removes the record for {@linkcode state}. A no-op when `sessionStorage` is
   * unavailable (SSR / non-browser).
   */
  delete(state: string): void {
    const storage = this.#storage();
    if (!storage) return;
    storage.removeItem(this.#keyPrefix + state);
  }

  /**
   * Removes every record under the configured key prefix, leaving unrelated
   * `sessionStorage` entries intact. A no-op when `sessionStorage` is
   * unavailable (SSR / non-browser).
   */
  clear(): void {
    const storage = this.#storage();
    if (!storage) return;
    const keysToRemove: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const key = storage.key(i);
      if (key && key.startsWith(this.#keyPrefix)) keysToRemove.push(key);
    }
    for (const key of keysToRemove) storage.removeItem(key);
  }

  #storage(): Storage | null {
    if (typeof sessionStorage === "undefined") return null;
    return sessionStorage;
  }
}
