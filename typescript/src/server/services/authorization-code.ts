/**
 * Authorization code service interface and abstract implementation.
 * @module
 */

import { rejectLegacyTime } from "../../utils/_time-options.ts";
import type { SecretInput } from "../../models/secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { OAuth2Types } from "../../models/types.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { Scope } from "../../models/scope.ts";

/**
 * Service interface for authorization code management.
 */
export interface AuthorizationCodeService<App extends OAuth2Types> {
  /** Generates an authorization code string. */
  generateCode: (
    client: App["client"],
    user: App["user"],
    scope?: Scope | null,
  ) => Promise<SecretInput>;

  /** Gets the date that a new authorization code would expire at. */
  expiresAt: (
    client: App["client"],
    user: App["user"],
    scope?: Scope | null,
  ) => Promise<Date>;

  /** Retrieves an existing authorization code. */
  get: (code: string) => Promise<AuthorizationCode<App> | undefined>;

  /**
   * Saves an authorization code, preserving its `authenticationContext`
   * snapshot on save and retrieval. With DPoP enabled, preserve `dpopJkt`
   * exactly on both save and retrieval. Leave legacy context absent. When the
   * authorization code grant enables `resourceIndicators`, also persist
   * `resource` exactly and restore it from {@linkcode get}; the grant reads
   * the code back after saving it and refuses to issue one that lost it.
   */
  save: (
    authorizationCode: AuthorizationCode<App>,
  ) => Promise<AuthorizationCode<App>>;

  /**
   * Revokes an authorization code, accepting the record or its raw string.
   *
   * **Implementations must compare and delete atomically**: resolve `true`
   * only for the call that removed a live code, and `false` for every other
   * call — a code already revoked, expired, or never stored. An
   * implementation that reads then deletes in two steps, or that returns
   * `true` unconditionally, lets two concurrent revocations both claim the
   * code. In SQL this is a
   * `DELETE ... WHERE code = $1` whose affected-row count is the answer.
   * `runAuthorizationCodeServiceContractTests` races concurrent callers on one
   * code to check it.
   */
  revoke: (code: string) => Promise<boolean>;
}

/** Options for {@linkcode authorizationCodeServiceDefaults}. */
export interface AuthorizationCodeServiceDefaultsOptions {
  /** Lifetime of authorization codes in seconds. Defaults to 600 (10 minutes). */
  lifetimeSeconds?: number;
  /** Time source for code expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * The authorization-code-service methods
 * {@linkcode authorizationCodeServiceDefaults} supplies.
 */
export type AuthorizationCodeServiceDefaults<App extends OAuth2Types> = Pick<
  AuthorizationCodeService<App>,
  "generateCode" | "expiresAt"
>;

/**
 * Default implementations of the authorization-code-service methods that are
 * not storage, for a service to compose with its own `get`, `save` and
 * `revoke`: `generateCode` returns `crypto.randomUUID()` and `expiresAt` is
 * now plus `lifetimeSeconds` (600 seconds by default).
 *
 * @example
 * ```ts
 * import {
 *   type AuthorizationCodeService,
 *   authorizationCodeServiceDefaults,
 * } from "@udibo/oauth2/server/authorization";
 * import type { Client } from "@udibo/oauth2/server";
 *
 * interface AppUser {
 *   id: string;
 * }
 * declare const storage: Pick<
 *   AuthorizationCodeService<{ client: Client; user: AppUser }>,
 *   "get" | "save" | "revoke"
 * >;
 *
 * const codes: AuthorizationCodeService<{ client: Client; user: AppUser }> = {
 *   ...authorizationCodeServiceDefaults({ lifetimeSeconds: 300 }),
 *   ...storage,
 * };
 * ```
 */
export function authorizationCodeServiceDefaults<App extends OAuth2Types>(
  options: AuthorizationCodeServiceDefaultsOptions = {},
): AuthorizationCodeServiceDefaults<App> {
  rejectLegacyTime(options, "lifetime");
  const lifetime = options.lifetimeSeconds ?? 600;
  const clock = options.clock ?? systemClock;
  return {
    generateCode: () => Promise.resolve(crypto.randomUUID()),
    expiresAt: () => Promise.resolve(new Date(clock.now() + lifetime * 1000)),
  };
}
