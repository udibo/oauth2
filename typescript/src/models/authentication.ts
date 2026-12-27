import type { ActorClaim } from "./token.ts";
/**
 * Verified authentication claims for one event, supplied by application policy.
 *
 * Capture this context at authorization-code issuance and persist it on codes
 * and tokens. Refresh rotations retain the original event. Omit unknown claims;
 * neither a requested assurance level nor token issuance time is evidence.
 *
 * @example
 * ```ts
 * const event: AuthenticationContext = {
 *   auth_time: 1_700_000_000,
 *   acr: "urn:example:password",
 *   amr: ["pwd"],
 * };
 * ```
 */
export interface AuthenticationContext {
  /** Verified authentication time in Unix seconds, not token issuance time. */
  readonly auth_time?: number;
  /** Achieved authentication context, never the requested preference. */
  readonly acr?: string;
  /** Truthful authentication methods; omitted when the complete set is unknown. */
  readonly amr?: readonly string[];
}

/**
 * The OpenID Connect authentication controls of one authorization request,
 * validated by the authorization server and handed to the application's
 * `authenticateUser` and `handleConsent` callbacks.
 *
 * The server enforces what it can verify: `prompt=none` never reaches a login
 * or consent page, and a code is issued only when the returned authentication
 * satisfies `prompt=login` and `max_age` (see
 * `satisfiesAuthenticationRequest`). `acrValues` is a preference the
 * application meets as it can; report the `acr` it actually achieved.
 *
 * @example
 * ```ts
 * const authentication: AuthenticationRequest = {
 *   prompt: ["login"],
 *   maxAgeSeconds: 300,
 *   acrValues: ["urn:example:mfa"],
 * };
 * ```
 */
export interface AuthenticationRequest {
  /** Requested `prompt` values, each one the server supports; empty when absent. */
  readonly prompt: readonly string[];
  /** Requested `max_age` in seconds, when present. */
  readonly maxAgeSeconds?: number;
  /** Requested `acr_values` in preference order; empty when absent. */
  readonly acrValues: readonly string[];
  /**
   * The syntactically valid `resource` (RFC 8707) the client asked for,
   * exactly as spelled. It is not yet accepted by `acceptedResource`, which
   * runs after consent; do not record consent for it as granted until a code
   * is actually issued. Set only when the authorization code grant enables
   * `resourceIndicators` and the request names a resource. Show it on the
   * consent screen, and key any remembered consent (the `authorizedScope`
   * that `authenticateUser` returns) by it where access differs between
   * resources.
   */
  readonly resource?: string;
  /**
   * The RFC 8693 actor `authenticateUser` returned: someone signed in as the
   * user. Set only on the consent handler's call. A consent given here is
   * the actor's, not the user's, so never remember it as the user's
   * `authorizedScope`.
   */
  readonly actor?: ActorClaim;
}
