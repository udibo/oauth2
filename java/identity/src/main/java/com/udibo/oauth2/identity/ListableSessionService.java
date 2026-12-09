package com.udibo.oauth2.identity;

import java.util.List;

/**
 * The optional listing half of {@link RevocableSessionService}: a user's live sessions as {@link
 * SessionSummary} rows, so a "where you're signed in" screen renders one typed shape and wires its
 * revoke buttons against it. Check for it with {@link IdentitySessions#supportsListing}.
 *
 * <p>Only a store that keeps a server-side record can implement it: the paired revoke buttons
 * promise immediate revocation, which a stateless self-contained-token store cannot honor.
 */
public interface ListableSessionService extends RevocableSessionService {
  /**
   * A user's live sessions, most recently active first. Leaves out ended sessions (revoked,
   * expired, idle-timed-out) and never carries a session secret, hash or token material.
   *
   * @param userId the account
   * @return the rows
   * @throws Exception when the store fails
   */
  List<SessionSummary> listByUser(String userId) throws Exception;
}
