package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * Stores issued tokens. It holds no policy: lifetimes and scope decisions belong to the token
 * policy, and token values come from the token generator.
 *
 * <p>Keep token values as digests, the way a database-backed store should; a record from {@link
 * #getRefreshToken} or {@link #getRevokedRefreshToken} may then carry an empty access token.
 * Persist and restore every field of {@link Token} except {@code nonce}. The grants that need more
 * take a store implementing a capability interface too: {@link AuthorizationCodeTokenStore} and
 * {@link RefreshTokenStore}. {@code MemoryTokenStore} in the testing artifact is an in-memory one,
 * and {@code TokenStoreContract} checks an implementation.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenStore<TClient extends Client, TUser extends User>
    extends TokenReader<TClient, TUser> {
  /**
   * The live refresh token record.
   *
   * @param refreshToken the refresh token, unauthenticated input
   * @return the record, or {@code null}
   * @throws Exception when the lookup fails
   */
  @Nullable RefreshToken<TClient, TUser> getRefreshToken(String refreshToken) throws Exception;

  /**
   * Persists an access token. A token carrying a {@link Token#code()} is indexed by that code for
   * {@link AuthorizationCodeTokenStore#revokeCode}.
   *
   * @param token the token
   * @return the stored token
   * @throws Exception when it cannot be stored
   */
  Token<TClient, TUser> save(Token<TClient, TUser> token) throws Exception;

  /**
   * Persists an access token with its refresh token. A refresh token whose family was revoked is
   * stored already revoked.
   *
   * @param token the record
   * @return the stored record
   * @throws Exception when it cannot be stored
   */
  RefreshToken<TClient, TUser> saveRefreshToken(RefreshToken<TClient, TUser> token)
      throws Exception;

  /**
   * Revokes the token {@code value} names, as {@code tokenType} says which kind it is, answering
   * {@code true} only for the call that removed a live token. A revoked refresh token is kept as a
   * tombstone for {@link #getRevokedRefreshToken}, and its access token ends with it. Compare and
   * delete atomically, as for {@link AuthorizationCodeService#revoke}.
   *
   * <p>A revoke racing a {@link RefreshTokenStore#rotate} of the same refresh token either removes
   * it before the rotation claims it, or answers {@code false} only once the rotated-out tombstone
   * is visible through {@link #getRevokedRefreshToken}, so a caller that falls back to the
   * tombstone, as a revocation endpoint does, can still revoke the family.
   *
   * @param value the token, unauthenticated input
   * @param tokenType which kind it is
   * @return whether this call removed it
   * @throws Exception when the store fails
   */
  boolean revoke(String value, TokenTypeHint tokenType) throws Exception;

  /**
   * A revoked or rotated-out refresh token, kept so the refresh grant can detect replay (RFC 9700
   * section 4.14.2).
   *
   * @param refreshToken the refresh token, unauthenticated input
   * @return the tombstone, or {@code null} for a live or unknown token
   * @throws Exception when the lookup fails
   */
  @Nullable RefreshToken<TClient, TUser> getRevokedRefreshToken(String refreshToken)
      throws Exception;

  /**
   * Revokes every live token of a rotation family and keeps the family revoked, so a successor that
   * a concurrent rotation saves afterwards is stored already revoked.
   *
   * @param familyId the family
   * @return whether a live token was removed
   * @throws Exception when the store fails
   */
  boolean revokeFamily(String familyId) throws Exception;

  /**
   * Revokes every token issued for {@code userId} and keeps each of the user's rotation families
   * revoked, as {@link #revokeFamily} does.
   *
   * @param userId the user
   * @return whether a live token was removed
   * @throws Exception when the store fails
   */
  boolean revokeByUser(String userId) throws Exception;
}
