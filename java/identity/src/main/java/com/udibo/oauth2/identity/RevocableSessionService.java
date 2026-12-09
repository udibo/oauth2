package com.udibo.oauth2.identity;

/**
 * Revocation a session store exposes so credential-change flows can end sessions. Implement it over
 * your own session storage (database, Redis, key-value store). After a password reset the other
 * sessions must end, or a compromised account's other devices stay signed in.
 *
 * <p>A store that keeps server-side records can also implement {@link ListableSessionService} for a
 * "where you're signed in" screen.
 */
public interface RevocableSessionService {
  /**
   * Revokes every session belonging to {@code userId}, after a password reset or another
   * full-account credential change.
   *
   * @param userId the account
   * @return how many sessions this call revoked; concurrent calls never count one session twice
   * @throws Exception when the store fails
   */
  int revokeAllByUser(String userId) throws Exception;

  /**
   * Revokes the user's sessions except {@code keepSessionId}: "sign out everywhere else" after a
   * password change in the current session. A {@code keepSessionId} that belongs to another user
   * exempts nothing.
   *
   * @param userId the account
   * @param keepSessionId the session to keep
   * @return how many sessions this call revoked
   * @throws Exception when the store fails
   */
  int revokeOthers(String userId, String keepSessionId) throws Exception;
}
