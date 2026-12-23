/**
 * Backend-for-Frontend adapter for Hono.
 *
 * Exposes a {@link HonoBff} class that wraps an
 * `DirectClient` constructed with a client secret, plus the
 * {@link SessionStore} contract and two ready-to-use implementations
 * ({@link MemorySessionStore}, {@link EncryptedCookieSessionStore}), and the
 * {@link AuthRequestStorageFactory} contract with two of its own
 * ({@link MemoryAuthRequestStorageFactory},
 * {@link EncryptedCookieAuthRequestStorage}). `HonoBff` requires one of each:
 * the encrypted-cookie pair works across instances with no shared server, and
 * the memory pair serves a single process, tests and local development.
 *
 * Need a server-side store (Postgres, Redis, …)? Implement the
 * {@link SessionStore} interface, plus {@link RefreshLockStore} when several
 * instances share it, and verify it with `runSessionStoreContractTests` from
 * `@udibo/oauth2/hono/bff/testing`.
 *
 * @module
 */

export {
  type BackchannelLogoutSubject,
  type BffCallbackError,
  HonoBff,
  type HonoBffBackchannelOptions,
  type HonoBffCookieOptions,
  type HonoBffCsrfOptions,
  type HonoBffOptions,
  type HonoBffPaths,
  type HonoBffResourceServer,
  SessionCookieTooLargeError,
} from "./bff.ts";
export {
  type AuthRequestCookieOptions,
  type AuthRequestStorageFactory,
  EncryptedCookieAuthRequestStorage,
  encryptedCookieAuthRequestStorage,
  type EncryptedCookieAuthRequestStorageOptions,
  MemoryAuthRequestStorageFactory,
} from "./auth-request-store.ts";
export {
  DEFAULT_PROXY_FORWARD_HEADERS,
  type HonoBffProxyOptions,
} from "./proxy.ts";
export {
  type BackchannelLogoutStore,
  type BoundedSessionStore,
  DEFAULT_SESSION_MAX_AGE_MS,
  EncryptedCookieSessionStore,
  type EncryptedCookieSessionStoreOptions,
  matchesLogout,
  MemorySessionStore,
  type MemorySessionStoreOptions,
  type RefreshLease,
  type RefreshLockStore,
  restoreSessionData,
  type SessionData,
  type SessionStore,
  sessionStoreMaxAgeMs,
  type StoredSessionData,
  storedSessionData,
  supportsBackchannelLogout,
} from "./session-store.ts";
