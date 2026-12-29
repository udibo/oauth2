/**
 * Device authorization service interface for the Device Authorization Grant (RFC 8628).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628
 * @module
 */

import { Secret, type SecretInput } from "../../models/secret.ts";
import type { OAuth2Types } from "../../models/types.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type { Scope } from "../../models/scope.ts";

/**
 * Names a stored device authorization by one of its codes: the device code
 * the device polls with, or the user code the user enters.
 */
export type DeviceAuthorizationKey =
  | { kind: "deviceCode"; deviceCode: string }
  | { kind: "userCode"; userCode: string };

/**
 * Builds the {@linkcode DeviceAuthorizationKey} for a record a device
 * authorization store returned: its device code when it carries one, as a
 * record from `getByDeviceCode` does, otherwise its user code, as a record
 * from `getByUserCode` does.
 *
 * @example
 * ```ts
 * import {
 *   type DeviceAuthorizationService,
 *   deviceAuthorizationKey,
 * } from "@udibo/oauth2/server/authorization";
 * import type { Client } from "@udibo/oauth2/server";
 *
 * interface User {
 *   id: string;
 * }
 * declare const deviceService: DeviceAuthorizationService<
 *   { client: Client; user: User }
 * >;
 * declare const userCode: string;
 * declare const user: User;
 *
 * const authorization = await deviceService.getByUserCode(userCode);
 * if (authorization) {
 *   await deviceService.approve(deviceAuthorizationKey(authorization), user);
 * }
 * ```
 */
export function deviceAuthorizationKey(authorization: {
  deviceCode: SecretInput;
  userCode: SecretInput;
}): DeviceAuthorizationKey {
  const deviceCode = Secret.from(authorization.deviceCode);
  return deviceCode.isEmpty
    ? {
        kind: "userCode",
        userCode: Secret.from(authorization.userCode).expose(),
      }
    : { kind: "deviceCode", deviceCode: deviceCode.expose() };
}

/**
 * Service interface for managing device authorizations.
 *
 * Implementations must handle:
 * - Generating and storing device codes and user codes
 * - Looking up device codes for polling
 * - Looking up user codes for user authorization
 * - Marking pending codes as authorized or denied, once
 * - Cleaning up expired codes
 *
 * **Methods that change an authorization take a {@linkcode
 * DeviceAuthorizationKey}**, naming it by either code: a store that keeps only
 * code digests cannot recover the device code from a user-code lookup, so a
 * verification page names the authorization by its user code, and the grant
 * by its device code. Each method must resolve the same stored authorization,
 * and drop both of its lookups on revoke, whichever code the key carries.
 * {@linkcode deviceAuthorizationKey} builds a key from a record this store
 * returned.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628
 */
export interface DeviceAuthorizationService<App extends OAuth2Types> {
  /**
   * Lifetime of device codes in seconds. RFC 8628 sets no default; 15–30
   * minutes is common.
   */
  lifetimeSeconds: number;

  /**
   * Minimum polling interval in seconds, copied onto each new authorization
   * and returned to the device as `interval`. The grant answers a faster poll
   * with `slow_down` and adds 5 seconds to that authorization's interval
   * (RFC 8628 §3.5).
   */
  intervalSeconds: number;

  /**
   * Generates a unique device code.
   *
   * The device code is a long, high-entropy string used by the client
   * to poll for authorization status.
   */
  generateDeviceCode: (
    client: App["client"],
    scope?: Scope | null,
  ) => Promise<SecretInput>;

  /**
   * Generates a user code.
   *
   * The user code should be short and easy for users to type.
   * Common formats include: ABCD-1234, WDJB-MJHT, 12345678
   */
  generateUserCode: (
    client: App["client"],
    scope?: Scope | null,
  ) => Promise<SecretInput>;

  /**
   * Returns when the codes should expire.
   */
  expiresAt: (client: App["client"], scope?: Scope | null) => Promise<Date>;

  /**
   * Saves a device authorization request.
   */
  save: (
    authorization: DeviceAuthorization<App>,
  ) => Promise<DeviceAuthorization<App>>;

  /**
   * Gets a device authorization by device code.
   *
   * Used by the client when polling for authorization status.
   */
  getByDeviceCode: (
    deviceCode: string,
  ) => Promise<DeviceAuthorization<App> | undefined>;

  /**
   * Gets a device authorization by user code.
   *
   * Used during user authorization to look up the pending request.
   */
  getByUserCode: (
    userCode: string,
  ) => Promise<DeviceAuthorization<App> | undefined>;

  /**
   * Marks a device authorization as authorized by the user.
   *
   * **Approve only a pending authorization, in one conditional write.** The
   * record must still be stored, unexpired, and neither approved nor denied;
   * otherwise reject and change nothing. In SQL this is an `UPDATE ... WHERE
   * device_code = $1 AND NOT authorized AND NOT denied AND expires_at > now()`
   * whose affected-row count decides. Never re-create a record that is gone:
   * the grant claims an authorization by revoking it, so an upsert here
   * after the claim makes the spent device code redeemable for a second
   * token. A second approval must not re-bind the device to another user. To
   * withdraw an approval before the device claims it, call
   * {@linkcode DeviceAuthorizationService.revoke}.
   *
   * @param key The authorization to approve
   * @param user The user who approved the request
   * @param scope Optional scope (may be narrower than originally requested).
   * The grant still passes the stored scope through
   * `TokenPolicy.acceptedScope` for this user when the device
   * redeems the code.
   */
  approve: (
    key: DeviceAuthorizationKey,
    user: App["user"],
    scope?: Scope | null,
  ) => Promise<DeviceAuthorization<App>>;

  /**
   * Marks a device authorization as denied by the user.
   *
   * The same precondition as
   * {@linkcode DeviceAuthorizationService.approve} applies: deny only
   * a stored, unexpired authorization that is neither approved nor denied, in
   * one conditional write, and reject otherwise without re-creating it.
   */
  deny: (key: DeviceAuthorizationKey) => Promise<DeviceAuthorization<App>>;

  /**
   * Records that the device polled now, storing its current polling
   * `interval` in seconds, and returns the updated record.
   *
   * Used to track polling frequency and enforce slow_down errors.
   *
   * **A failure here is re-classified by re-reading the device code.** The
   * grant calls this only on the non-terminal polling path, and when it
   * rejects, the grant asks {@linkcode
   * DeviceAuthorizationService.getByDeviceCode} whether the record is
   * still stored: gone means a concurrent poll claimed it, and the caller is
   * refused `invalid_grant`; still there means the store itself failed, and
   * the original error propagates. **That read must therefore be at least as
   * fresh as the write that just failed** — serve it from the primary, never a
   * replica that can lag behind it, or a transient write failure on a live
   * authorization will tell a legitimate device its code was already used,
   * which RFC 8628 §3.5 makes terminal.
   */
  updateLastPolled: (
    key: DeviceAuthorizationKey,
    interval: number,
  ) => Promise<DeviceAuthorization<App>>;

  /**
   * Revokes a device authorization, named by either of its codes.
   *
   * **Implementations must compare and delete atomically**: resolve `true`
   * only for the call that removed a live authorization, and `false` for
   * every other call — one already revoked, expired, or never stored. Callers
   * build single-use checks on this boolean, so a revoke that reads then
   * deletes in two steps, or returns `true` unconditionally, answers true to
   * every overlapping caller. In SQL this is a `DELETE ... WHERE device_code =
   * $1` (or `user_code`) whose affected-row count is the answer.
   *
   * **The authorization must become unreachable by both of its codes.** A
   * verification page revokes by user code to cancel a request; if that
   * leaves the device-code entry behind, the device's next poll still redeems
   * the cancelled — possibly already approved — authorization for a token.
   */
  revoke: (key: DeviceAuthorizationKey) => Promise<boolean>;
}
