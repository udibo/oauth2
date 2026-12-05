/**
 * React context wiring for the OAuth2 client.
 *
 * Internal — consumers should reach for {@link useOAuth2} (the hook),
 * {@link OAuth2Provider}, {@link RequireAuth}, and {@link OAuth2Callback}
 * rather than the context object directly.
 *
 * @module
 */

import { type Context, createContext } from "react";

import type {
  OAuth2ClientInterface,
  OAuth2Error,
  UserInfoClaims,
} from "../client/mod.ts";

/** Shape exposed by `useOAuth2()`. */
export interface OAuth2State {
  /** Whether a user is currently authenticated. */
  isAuthenticated: boolean;
  /**
   * `true` while the provider's initial session probe is in flight; `false`
   * once it settles, and from the start when the provider is given
   * `initialState`. A later token refresh does not set it.
   */
  isLoading: boolean;
  /**
   * Current user claims, or `null` when unauthenticated. From
   * `GET /auth/session` behind a `BffClient`; the decoded `id_token` claims
   * (or the `userinfo_endpoint` body) behind a `DirectClient`. Can also be
   * `null` while `isAuthenticated` is `true`, until the claims load: a
   * `DirectClient` reloaded with only a stored refresh token has none until
   * its first refresh, and after a new sign-in until that session's claims
   * load. For role and permission checks use
   * `useAuthorization()`, which also reads a `DirectClient`'s UserInfo
   * endpoint when the ID token was decoded here.
   */
  user: UserInfoClaims | null;
  /** Last error surfaced by the client, or `null`. */
  error: OAuth2Error | null;
  /**
   * Seconds until the session's access token expires, or `null` when unknown.
   * The provider calls `client.renewSession()` shortly before this elapses.
   */
  sessionExpiresIn: number | null;
  /**
   * A URL that ends the session, or `null` when the client has none to offer.
   * Lets a UI render a sign-out link without hardcoding the path.
   */
  logoutUrl: string | null;
}

/** Internal context value shared by the provider and consumers. */
export interface OAuth2ContextValue extends OAuth2State {
  /** The underlying client — a `BffClient` or a `DirectClient`. */
  client: OAuth2ClientInterface;
}

/**
 * Internal context — providers wire up the value, consumers read it
 * through `useOAuth2()`. Default `null` so `useOAuth2()` can throw a
 * clear error when called outside any provider.
 */
export const OAuth2Context: Context<OAuth2ContextValue | null> =
  createContext<OAuth2ContextValue | null>(null);
