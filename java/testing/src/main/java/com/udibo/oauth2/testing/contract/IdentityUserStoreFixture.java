package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;

/**
 * What the {@link IdentityUserStoreContract} drives: an empty store plus the application-owned
 * helpers that seed and inspect it. Build a fresh one for each test.
 *
 * @param <TUser> the application's user type
 */
public interface IdentityUserStoreFixture<TUser extends IdentityUser> {
  /** A step of {@link IdentityUserStore#resetCredential} that {@link #failNextReset} can break. */
  enum ResetStep {
    /** Writing the new credential. */
    CREDENTIAL,
    /** Dropping the imported hash; only used when the suite checks legacy credentials. */
    LEGACY,
    /** Revoking the user's sessions. */
    SESSIONS
  }

  /**
   * The store under test, empty.
   *
   * @return the store
   */
  IdentityUserStore<TUser> store();

  /**
   * A valid, application-shaped user id that is absent from the store.
   *
   * @return the id
   */
  String unknownUserId();

  /**
   * A valid profile for a sequence number (1 or 2); the same number gives the same profile, and the
   * two are distinct.
   *
   * @param sequence the sequence number
   * @return the profile
   */
  IdentityUserContractProfile profile(int sequence);

  /**
   * Removes the user's native credential, to exercise a compare-and-set from none.
   *
   * @param userId the user
   * @throws Exception when the store fails
   */
  void removeCredential(String userId) throws Exception;

  /**
   * Changes the user's current email without verifying it.
   *
   * @param userId the user
   * @param email the new address
   * @throws Exception when the store fails
   */
  void setEmail(String userId, String email) throws Exception;

  /**
   * Reads the persisted verification flag.
   *
   * @param userId the user
   * @return whether the email is verified
   * @throws Exception when the store fails
   */
  boolean isEmailVerified(String userId) throws Exception;

  /**
   * Seeds an imported hash. Needed only when {@link IdentityUserStoreContract#legacyCredentials()}
   * is on; the default refuses.
   *
   * @param userId the user
   * @param hash the imported hash
   * @throws Exception when the store fails
   */
  default void setLegacyCredential(String userId, Secret hash) throws Exception {
    throw new UnsupportedOperationException("setLegacyCredential is required for legacy checks");
  }

  /**
   * Starts a live session for the user.
   *
   * @param userId the user
   * @return the session id
   * @throws Exception when the store fails
   */
  String startSession(String userId) throws Exception;

  /**
   * Whether the application would still accept a session.
   *
   * @param sessionId the session id
   * @return whether it is live
   * @throws Exception when the store fails
   */
  boolean isSessionLive(String sessionId) throws Exception;

  /**
   * Makes the next {@link IdentityUserStore#resetCredential} call throw at {@code step}, after the
   * other writes have had their chance to run inside the transaction.
   *
   * @param step the step to break
   * @throws Exception when the fault cannot be armed
   */
  void failNextReset(ResetStep step) throws Exception;

  /**
   * Releases the fixture's resources after each test. A no-op by default.
   *
   * @throws Exception when cleanup fails
   */
  default void dispose() throws Exception {}
}
