import type { Secret } from "./secret.ts";
import type { Scope } from "./scope.ts";
import type { OAuth2Types } from "./types.ts";
import type { AuthenticationContext } from "./authentication.ts";

/**
 * Token model representing an access token.
 *
 * Returned by the token services and the resource server, and part of the
 * public `TokenStore` / `TokenReader` surface that
 * consumers implement. The generic parameters allow customizing the client,
 * user, and scope types.
 */
export interface Token<App extends OAuth2Types> {
  /** The access token string. */
  accessToken: Secret;
  /** When the access token expires. */
  accessTokenExpiresAt?: Date;
  /** The client this token was issued to. */
  client: App["client"];
  /** The user this token was issued for (if applicable). */
  user?: App["user"];
  /**
   * Exact resource URI (RFC 8707) this token is bound to: accepted by an
   * opted-in client-credentials policy, carried from a resource-bound
   * authorization code, or inherited from a resource-bound refresh token.
   * Persist and restore it on every token read, refresh-token and revoked
   * records included; never derive it from a later request or the client's
   * current configuration. Absent for unbound tokens. Resource authority
   * still belongs to the application.
   */
  resource?: string;
  /** The scope granted to this token. */
  scope?: Scope | null;
  /**
   * The verified claims this token carried, when the reader that produced it
   * had them — a validated JWT's payload, or an introspection response. The
   * resource server builds its `Authorization` from these; a DB-backed token
   * service may leave them unset, which yields an authorization with scope
   * only.
   */
  claims?: Record<string, unknown>;
  /** The authorization code used to generate this token, for replay detection per RFC 6819. */
  code?: Secret;
  /**
   * The SHA-256 digest, as lowercase hex, of the PKCE `code_verifier` that
   * redeemed {@linkcode Token.code}. The authorization code grant sets it on a
   * code redeemed with PKCE. A token service persists it with the code, so
   * `revokeCode` can tell a replay that presents that verifier from one that
   * only names the client.
   */
  codeVerifierHash?: string;
  /**
   * OIDC nonce carried transiently from the authorization code so the token
   * endpoint can echo it in the id_token. Not persisted by token stores.
   */
  nonce?: string;
  /**
   * Immutable event inherited from the code or refresh ancestor. Token stores
   * must persist and restore it; never reconstruct it from the current session.
   * Machine credentials omit it.
   */
  authenticationContext?: AuthenticationContext;
  /**
   * The party acting on the subject's behalf (RFC 8693 §4.1), set on a token
   * issued by token exchange. Persist and restore it on every token read: a
   * store that drops it makes a delegated token look like the subject's own.
   */
  actor?: ActorClaim;
  /**
   * The lowercase hex SHA-256 digest of the access token this token was
   * exchanged from. A token service that persists it must treat the token as
   * revoked once the token it names is revoked, recursively, so revoking a
   * subject token ends every token exchanged from it.
   */
  exchangedFrom?: string;
  /**
   * The key the token is bound to (RFC 9449 §6), set when the token request
   * carried a valid DPoP proof. Persist and restore it on every token read: a
   * store that drops it turns a sender-constrained token into a bearer token,
   * so the token endpoint refuses and revokes a token whose stored copy lost
   * it.
   */
  confirmation?: TokenConfirmation;
}

/**
 * The RFC 7800 `cnf` claim of a sender-constrained token. `jkt` is the
 * RFC 7638 SHA-256 thumbprint of the DPoP proof key, base64url-encoded.
 *
 * @example
 * ```ts
 * import type { TokenConfirmation } from "@udibo/oauth2/server";
 *
 * const cnf: TokenConfirmation = {
 *   jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
 * };
 * ```
 */
export interface TokenConfirmation {
  /** The base64url SHA-256 JWK thumbprint of the proof key. */
  jkt: string;
}

/**
 * The RFC 8693 `act` claim: who is acting, and the earlier actor it acted
 * through, most recent actor outermost. `sub`, `client_id` and `act` are the
 * whole claim: a store must return them as saved, in any key order, and the
 * library compares only these three (any other member a store adds is
 * ignored).
 *
 * @example
 * ```ts
 * import type { ActorClaim } from "@udibo/oauth2/server";
 *
 * const act: ActorClaim = {
 *   sub: "agent-client",
 *   client_id: "agent-client",
 *   act: { sub: "user-42", client_id: "support-console" },
 * };
 * ```
 */
export interface ActorClaim {
  /** The actor's subject: a user's subject, or a client id for a client. */
  sub: string;
  /** The client the actor's credential was issued to. */
  client_id: string;
  /** The actor this one acted through, when the subject token was delegated. */
  act?: ActorClaim;
}

/**
 * Token with refresh token capability.
 *
 * `accessToken` may be an empty string on a record a token service returns
 * from `getRefreshToken` or `getRevokedRefreshToken`: the server never reads
 * it from those lookups, so a store that keeps only digests need not recover
 * it. The server hands such a record back to the service's own `revoke`
 * and `rotate` unchanged, and a refresh token presented for
 * introspection reaches the server's `canIntrospectToken` and
 * `introspectionClaims` hooks as that same record, so those hooks may see an
 * empty `accessToken`. A record returned from `save`,
 * `rotate` or an exchange method carries the real value, which becomes the
 * response's `access_token`.
 */
export interface RefreshToken<App extends OAuth2Types> extends Token<App> {
  /**
   * Permissions retained for refresh after an access-only reduction.
   * Absence means this token's access scope. Persist and restore it in the
   * same transaction as the refresh token and family metadata.
   */
  refreshScope?: Scope;
  /** The refresh token string. */
  refreshToken: Secret;
  /** When the refresh token expires. */
  refreshTokenExpiresAt?: Date;
  /**
   * The rotation family this refresh token belongs to: assigned at first
   * issuance and inherited by every rotation, so replay of a rotated-out
   * member can revoke the whole family (reuse detection).
   */
  familyId?: string;
  /**
   * When the rotation family was first issued: set alongside
   * {@linkcode RefreshToken.familyId} at first issuance and carried unchanged
   * through every rotation. It anchors the absolute cap
   * ({@linkcode TokenStore.refreshTokenFamilyExpiresAt}), so a token
   * service that persists refresh tokens **must** persist and restore it —
   * dropping it on the round trip disables the cap.
   *
   * A record without an anchor rotates once uncapped; that rotation is issued
   * with a fresh anchor, so the family is capped from then on.
   */
  familyCreatedAt?: Date;
  /**
   * When the refresh grant rotated this token out. A token service sets it in
   * `rotate` and returns it from `getRevokedRefreshToken`; the refresh
   * grant's `replayGraceSeconds` and the revocation endpoint's family
   * revocation both need it. A token revoked any other way has none.
   */
  rotatedAt?: Date;
}

/**
 * Standard OAuth2 token response.
 *
 * Returned by the token endpoint as defined in RFC 6749 Section 5.1.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-5.1
 */
export interface TokenResponse {
  /**
   * `DPoP` for a token bound to a DPoP proof key (RFC 9449 §5), otherwise
   * `Bearer`.
   */
  token_type: "Bearer" | "DPoP";
  /**
   * The type of the issued token, present on token exchange responses
   * (RFC 8693 §2.2.1).
   */
  issued_token_type?: string;
  /** The access token issued by the authorization server. */
  access_token: string;
  /** Token lifetime in seconds. */
  expires_in?: number;
  /** Refresh token for obtaining new access tokens. */
  refresh_token?: string;
  /** Space-delimited list of granted scopes. */
  scope?: string;
  /** OIDC ID Token, present when the `openid` scope was granted to a user. */
  id_token?: string;
}

/**
 * Token introspection response as defined in RFC 7662.
 *
 * Used by resource servers to query the authorization server
 * about the state of an access token. Authorization servers MAY
 * include additional extension fields; the index signature exposes
 * them to mapping functions like
 * {@linkcode IntrospectionTokenReaderOptions.getClient}.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc7662#section-2.2
 */
export interface IntrospectionResponse {
  /** Whether the token is currently active. */
  active: boolean;
  /** The actor chain of a token issued by token exchange (RFC 8693 §4.1). */
  act?: ActorClaim;
  /** The key a DPoP-bound token is bound to (RFC 9449 §6.2). */
  cnf?: TokenConfirmation;
  /** Space-delimited list of scopes associated with the token. */
  scope?: string;
  /** Client identifier for the OAuth2 client that requested the token. */
  client_id?: string;
  /** Human-readable identifier for the resource owner. */
  username?: string;
  /** Type of the token (e.g., "Bearer"). */
  token_type?: string;
  /** Token expiration time (Unix timestamp). */
  exp?: number;
  /** Token issue time (Unix timestamp). */
  iat?: number;
  /** Token not-before time (Unix timestamp). */
  nbf?: number;
  /**
   * Subject identifier — the resource owner. Absent for a machine token
   * issued without a user (client credentials): its `client_id` identifies
   * the caller, and the missing `sub` marks that no resource owner is behind
   * the token.
   */
  sub?: string;
  /** Audience(s) the token is intended for. */
  aud?: string | string[];
  /** Issuer of the token. */
  iss?: string;
  /** Unique token identifier. */
  jti?: string;
  /** Extension fields. RFC 7662 allows servers to add their own claims. */
  [extension: string]: unknown;
}
