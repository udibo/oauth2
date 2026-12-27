package com.udibo.oauth2;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * Decides what a grant may issue: the scope and the expiries. Use {@link DefaultTokenPolicy} for
 * fixed lifetimes that accept the requested scope.
 *
 * <p>{@code user} is {@code null} for a client acting as its own resource owner (client
 * credentials); decide from the client alone then.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenPolicy<TClient extends Client, TUser extends User> {
  /**
   * Decides the scope to grant a client and user.
   *
   * @param client the client
   * @param user the resource owner, or {@code null}
   * @param scope the requested scope, or {@code null}
   * @return accept, grant another scope, or reject with {@code invalid_scope}
   * @throws Exception when the decision cannot be made
   */
  ScopeDecision acceptedScope(TClient client, @Nullable TUser user, @Nullable Scope scope)
      throws Exception;

  /**
   * The expiry of a new access token.
   *
   * @param client the client
   * @param user the resource owner, or {@code null}
   * @param scope the granted scope, or {@code null}
   * @return the expiry, or {@code null} for none
   * @throws Exception when it cannot be decided
   */
  @Nullable Instant accessTokenExpiresAt(
      TClient client, @Nullable TUser user, @Nullable Scope scope) throws Exception;

  /**
   * The expiry of a new refresh token.
   *
   * @param client the client
   * @param user the resource owner
   * @param scope the granted scope, or {@code null}
   * @return the expiry, or {@code null} for none
   * @throws Exception when it cannot be decided
   */
  @Nullable Instant refreshTokenExpiresAt(TClient client, TUser user, @Nullable Scope scope)
      throws Exception;

  /**
   * The absolute instant a rotation family stops being refreshable, from the family's anchor
   * ({@link RefreshToken#familyCreatedAt()}).
   *
   * <p><b>This method is the whole cap.</b> The grants clamp a rotation's access and refresh
   * expiries to the instant it returns and answer {@code invalid_grant} once it has passed; a
   * refresh-token record without {@code familyCreatedAt} is never capped. Return {@code null} and
   * the family is never capped.
   *
   * @param client the client
   * @param user the refreshed token's own user, or {@code null} when it has none
   * @param familyCreatedAt the family's anchor
   * @param scope the granted scope, or {@code null}
   * @return the cap, or {@code null} for none
   * @throws Exception when it cannot be decided
   */
  @Nullable Instant refreshTokenFamilyExpiresAt(
      TClient client, @Nullable TUser user, Instant familyCreatedAt, @Nullable Scope scope)
      throws Exception;
}
