import type { Secret } from "./secret.ts";
import type { OAuth2Types } from "./types.ts";
import type { Scope } from "./scope.ts";

/**
 * Device authorization request stored by the service.
 *
 * Contains all the information needed to complete the device flow
 * once the user has authorized the request.
 */
export interface DeviceAuthorization<App extends OAuth2Types> {
  /** The device verification code. */
  deviceCode: Secret;
  /** The user verification code (displayed to the user). */
  userCode: Secret;
  /** When the codes expire. */
  expiresAt: Date;
  /** The client that initiated the request. */
  client: App["client"];
  /** The scope requested by the client. */
  scope?: Scope | null;
  /** The minimum polling interval in seconds. */
  intervalSeconds: number;
  /** Whether the user has authorized the request. */
  authorized?: boolean;
  /** The user who authorized the request (set after authorization). */
  user?: App["user"];
  /** Whether the request was denied. */
  denied?: boolean;
  /** The last time the client polled for this code. */
  lastPolled?: Date;
}
