/**
 * React hook exposing the signed-in user's {@link Authorization} — the same
 * checkable object the resource server derives from an access token, built
 * here from the BFF session's claims or a `DirectClient`'s UserInfo response.
 *
 * @module
 */

import { useContext, useMemo } from "react";

import {
  type Authorization,
  authorizationFromClaims,
} from "../models/authorization.ts";
import { AuthorizationClaimsContext } from "./_authorization-claims.ts";
import { useOAuth2 } from "./use-oauth2.ts";

/**
 * The signed-in user's authorization, derived from the session's claims.
 *
 * Behind a `BffClient` the claims are the BFF session's. Behind a
 * `DirectClient`, `<OAuth2Provider>` reads the UserInfo endpoint once per
 * sign-in, since a server may leave `roles`, `permissions` and `org_roles`
 * out of the ID token. Once UserInfo has answered it decides those three
 * claims: one it omits is absent, whatever the ID token says. Until it
 * answers, every predicate is `false`. The ID-token claims are used only when
 * the server has no UserInfo endpoint, the request fails, or the answer's
 * `sub` is not the ID token's; an answer for another subject is discarded
 * whole, and the ID token's own `roles`, `permissions` and `org_roles` then
 * stand (OIDC Core §5.3.2). The claims clear on sign-out, when another user
 * signs in and when the provider's client changes; a token refresh does not
 * re-read them.
 *
 * Browser checks are **rendering hints only** — show or hide an affordance,
 * never gate the action itself; the API's middleware is the enforcement. An
 * unauthenticated session yields an empty authorization (every predicate
 * `false`), and these claims carry no OAuth2 scope, so
 * {@link Authorization.hasScope} answers `false` here — scope is the API's
 * check, not the browser's.
 *
 * @throws {Error} when called outside an `<OAuth2Provider>`.
 *
 * @example
 * ```tsx
 * import { useAuthorization } from "@udibo/oauth2/react";
 *
 * function PostActions() {
 *   const authorization = useAuthorization();
 *   return authorization.can("posts:write") ? <button>Edit</button> : null;
 * }
 * ```
 */
export function useAuthorization(): Authorization {
  const { user } = useOAuth2();
  const provided = useContext(AuthorizationClaimsContext);
  const claims = provided === undefined ? user : provided;
  return useMemo(() => authorizationFromClaims(claims), [claims]);
}
