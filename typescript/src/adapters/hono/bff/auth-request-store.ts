/**
 * {@link AuthRequestStorageFactory} implementations for {@link HonoBff}.
 *
 * The pending authorization request — the `state`, its PKCE code verifier, and
 * where to return afterwards — has to survive the round trip to the identity
 * provider. {@link MemoryAuthRequestStorageFactory} keeps it in the process
 * that started the flow, which breaks on any platform that spreads requests
 * across isolates or instances: `/auth/login` stores the record on one and
 * `/auth/callback` looks for it on another, so sign-in fails intermittently
 * with `unknown state parameter`. `HonoBff` therefore has no default; the
 * caller chooses.
 *
 * {@link EncryptedCookieAuthRequestStorage} carries the record in an encrypted
 * cookie instead (AES-GCM under a key derived from a server-held secret), so no
 * server-side storage is involved and any instance can complete the flow. Apps
 * that already have a database can implement {@link AuthRequestStorage} against
 * it instead.
 *
 * **Which storage you pick is a reliability decision, not a security one.**
 * Server-side storage on its own says a `state` is pending somewhere — never
 * that *this* browser is the one that started it, so a process-wide store like
 * {@link MemoryAuthRequestStorageFactory} would otherwise let anyone's browser complete anyone
 * else's pending sign-in (login CSRF). {@link HonoBff} closes that separately
 * and unconditionally: `/auth/login` also binds the `state` to the browser in
 * a short-lived cookie that `/auth/callback` requires, whichever storage is
 * configured. Choose here on whether every instance can read the record back.
 *
 * @module
 */

import type { Context } from "hono";
import { setCookie } from "hono/cookie";
import { deleteCookie, readCookie } from "./_cookie.ts";
import type { AuthRequestStorage } from "../../../client/mod.ts";
import {
  MemoryAuthRequestStorage,
  type MemoryAuthRequestStorageOptions,
} from "../../../client/mod.ts";
import {
  PendingSignIns,
  type EncryptedCookieAuthRequestStorageOptions,
} from "../../_shared/bff/auth-request-store.ts";
export type {
  AuthRequestCookieOptions,
  EncryptedCookieAuthRequestStorageOptions,
} from "../../_shared/bff/auth-request-store.ts";
/**
 * Resolves the {@link AuthRequestStorage} for a single request.
 *
 * {@link HonoBffOptions.authRequestStorage} takes one of these rather than a
 * bare storage because a cookie-backed store can only read and write through
 * the request's {@link Context}. Pass an
 * {@link EncryptedCookieAuthRequestStorage}, a
 * {@link MemoryAuthRequestStorageFactory} for a single process, or implement
 * `forRequest` over storage every instance shares. A storage that needs no
 * request context is wrapped as `{ forRequest: () => storage }`.
 */
export interface AuthRequestStorageFactory {
  /** Returns the storage bound to `c`, for the duration of that request. */
  forRequest(c: Context): AuthRequestStorage;
}

/**
 * Stateless {@link AuthRequestStorage}: the pending authorization requests live
 * in an AES-GCM cookie under a server-held secret, so `/auth/login` and
 * `/auth/callback` need not be served by the same instance.
 *
 * Reach for it whenever the BFF runs on more than one isolate or instance —
 * {@link MemoryAuthRequestStorageFactory} fails those deployments with
 * `unknown state parameter`. The AES key is derived on first use and shared by
 * every later request.
 *
 * Never share its secret across apps or deployments, and set
 * {@linkcode EncryptedCookieAuthRequestStorageOptions.keyContext} to the app's
 * client id or origin so a pending sign-in sealed by another app does not open
 * here.
 *
 * Its `take` removes the record from the cookie it writes back, keeping the
 * browser's other pending sign-ins, but it is not atomic: the record travels
 * with the browser, and an older copy of the cookie still opens until its TTL
 * passes. A replayed callback is bounded by the authorization server's
 * single-use code and PKCE. Register it with the contract suite's
 * `atomicTake: false`. Two concurrent callbacks for one sign-in both reach
 * the token endpoint, and an authorization server that revokes on code replay,
 * as `@udibo/oauth2`'s does, revokes the tokens the winner received, so the
 * user is signed out and has to sign in again.
 *
 * @example
 * ```ts
 * const bff = new HonoBff({
 *   client,
 *   sessionStore: new EncryptedCookieSessionStore({
 *     secret: process.env.SESSION_SECRET!,
 *   }),
 *   authRequestStorage: new EncryptedCookieAuthRequestStorage({
 *     secret: process.env.AUTH_REQUEST_SECRET!,
 *   }),
 * });
 * ```
 */
export class EncryptedCookieAuthRequestStorage implements AuthRequestStorageFactory {
  readonly #pending: PendingSignIns<Context>;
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
  constructor(options: EncryptedCookieAuthRequestStorageOptions) {
    this.#pending = new PendingSignIns(options, {
      readCookie,
      setCookie,
      deleteCookie,
    });
  }
  /** Returns the storage bound to `c`, for the duration of that request. */
  forRequest(c: Context): AuthRequestStorage {
    return this.#pending.forRequest(c);
  }
}

/**
 * Convenience factory for {@link EncryptedCookieAuthRequestStorage} — the same
 * as `new EncryptedCookieAuthRequestStorage(options)`, for call sites that
 * prefer a function to a constructor.
 *
 * @example
 * ```ts
 * import { encryptedCookieAuthRequestStorage } from "@udibo/oauth2/hono/bff";
 *
 * const authRequestStorage = encryptedCookieAuthRequestStorage({
 *   secret: process.env.AUTH_REQUEST_SECRET!,
 * });
 * ```
 */
export function encryptedCookieAuthRequestStorage(
  options: EncryptedCookieAuthRequestStorageOptions,
): EncryptedCookieAuthRequestStorage {
  return new EncryptedCookieAuthRequestStorage(options);
}

/**
 * In-process {@link AuthRequestStorageFactory}: every request shares one
 * {@link MemoryAuthRequestStorage}, so a sign-in completes only on the process
 * that started it.
 *
 * Pass it explicitly for a single long-lived process, tests and local
 * development. A deployment that can serve `/auth/login` and `/auth/callback`
 * from different instances or isolates fails sign-in with it, intermittently,
 * with an unknown `state`; use {@link EncryptedCookieAuthRequestStorage} or a
 * factory over shared storage there. The options are
 * {@link MemoryAuthRequestStorage}'s: records older than `ttlMs` (10 minutes
 * by default) are pruned and at most `maxEntries` (1000 by default) are held.
 *
 * @example
 * ```ts
 * import {
 *   HonoBff,
 *   MemoryAuthRequestStorageFactory,
 *   MemorySessionStore,
 * } from "@udibo/oauth2/hono/bff";
 * import { DirectClient } from "@udibo/oauth2/client";
 *
 * const bff = new HonoBff({
 *   client: new DirectClient({
 *     clientId: "local-app",
 *     clientSecret: "dev-secret",
 *     issuer: "http://localhost:8000",
 *   }),
 *   sessionStore: new MemorySessionStore(),
 *   authRequestStorage: new MemoryAuthRequestStorageFactory(),
 * });
 * ```
 */
export class MemoryAuthRequestStorageFactory implements AuthRequestStorageFactory {
  readonly #storage: MemoryAuthRequestStorage;

  /**
   * @throws {RangeError} When `maxEntries` is neither a positive integer nor
   * `Infinity`.
   */
  constructor(options: MemoryAuthRequestStorageOptions = {}) {
    this.#storage = new MemoryAuthRequestStorage(options);
  }

  /** Returns the process-wide storage; `c` is not consulted. */
  forRequest(_c: Context): AuthRequestStorage {
    return this.#storage;
  }
}
