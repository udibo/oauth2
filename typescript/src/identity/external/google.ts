/**
 * Google sign-in preset over the generic {@link oidcProvider} connector.
 *
 * @module
 */

import type { SecretInput } from "../../models/secret.ts";
import type { DiscoveryCache } from "../../client/discovery-cache.ts";
import type { Clock } from "../../utils/clock.ts";
import type { AzpPolicy } from "./_shared.ts";
import { oidcProvider } from "./oidc.ts";
import type { ExternalConnectionProvider } from "./provider.ts";

/** Options for {@link googleProvider}. */
export interface GoogleProviderOptions {
  /** OAuth client ID from the Google Cloud console ("Web application" type). */
  clientId: string;
  /** The matching OAuth client secret. */
  clientSecret: SecretInput;
  /** Scopes requested by default. Defaults to `["openid", "email", "profile"]`. */
  scopes?: string[];
  /**
   * `"offline"` asks Google for a refresh token, for calling its API after the
   * access token expires. Google sends one only the first time a person agrees,
   * so start with `prompt: "consent"` when connecting an account. Leave it out
   * for sign-in, which needs no refresh token.
   */
  accessType?: "online" | "offline";
  /**
   * How the id_token's `azp` claim is checked. Defaults to `"conditional"`.
   * Google's cross-client identity is the case for `"ignore"`: a token minted
   * for another client of the same project reports that client in `azp` while
   * `aud` is this one. See {@link AzpPolicy}.
   */
  azp?: AzpPolicy;
  /**
   * Clock tolerance, in seconds, for the id_token's `exp`, `nbf` and `iat`
   * claims. Defaults to 120.
   */
  clockToleranceSeconds?: number;
  /**
   * Fetch implementation for all provider traffic. Defaults to
   * `globalThis.fetch`. A wrapper must pass `init` through intact: its
   * `redirect` and `signal` carry the connector's redirect refusal and timeout.
   */
  fetch?: typeof fetch;
  /**
   * Cache Google's discovery document is read from and written to, shared with
   * any other connector given the same instance. Supply one when the connector
   * is rebuilt per request. See {@link OidcProviderOptions.discoveryCache}.
   */
  discoveryCache?: DiscoveryCache;
  /**
   * Time source for the id_token's time claims and the discovery and JWKS
   * caches. Defaults to the system clock; tests pass a manual clock.
   */
  clock?: Clock;
}

/**
 * Creates a Google connector: the generic OIDC connector pinned to issuer
 * `https://accounts.google.com` with id `"google"`.
 *
 * Claim mapping follows the OIDC normalization: `emailVerified` is `true`
 * only when Google asserts `email_verified: true`, and Google-specific claims
 * such as `hd` (the Workspace domain) stay available on
 * {@link ExternalProfile.raw}.
 *
 * @example
 * ```ts
 * const flow = new ExternalAuthFlow({
 *   provider: googleProvider({
 *     clientId: process.env.GOOGLE_CLIENT_ID!,
 *     clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
 *   }),
 * });
 * ```
 */
export function googleProvider(
  options: GoogleProviderOptions,
): ExternalConnectionProvider {
  return oidcProvider({
    id: "google",
    displayName: "Google",
    issuer: "https://accounts.google.com",
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    scopes: options.scopes,
    ...(options.accessType === undefined
      ? {}
      : { authorizationParams: { access_type: options.accessType } }),
    azp: options.azp,
    clockToleranceSeconds: options.clockToleranceSeconds,
    fetch: options.fetch,
    discoveryCache: options.discoveryCache,
    clock: options.clock,
  });
}
