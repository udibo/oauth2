package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.RevocableSessionService;
import com.udibo.oauth2.identity.SessionSummary;

/**
 * What the session-service contract suites drive: the service under test plus ways to seed and
 * inspect the sessions behind it. Build a fresh one, over empty storage, for each test.
 *
 * @param <TService> the service type
 */
public interface SessionServiceFixture<TService extends RevocableSessionService> {
  /** The state a seeded session is in. */
  enum State {
    /** A session that has not ended. */
    LIVE,
    /** A session that was revoked. */
    REVOKED,
    /** A session past its absolute lifetime. */
    EXPIRED,
    /** A session past its idle timeout. */
    IDLE_TIMED_OUT
  }

  /**
   * The service under test.
   *
   * @return the service
   */
  TService service();

  /**
   * The account most cases act on.
   *
   * @return a user id
   */
  String userId();

  /**
   * A second account, distinct from {@link #userId()}.
   *
   * @return a user id
   */
  String otherUserId();

  /**
   * A session id for a sequence number; the same number always gives the same id, and different
   * numbers give different ids. Use the id format your store issues.
   *
   * @param sequence the sequence number
   * @return the session id
   */
  String sessionId(int sequence);

  /**
   * Seeds a session for a user in a given state.
   *
   * @param userId the owner
   * @param summary the display row; its id is the session id
   * @param state the session's state
   * @throws Exception when seeding fails
   */
  void addSession(String userId, SessionSummary summary, State state) throws Exception;

  /**
   * Whether a session is still live (the store would accept it).
   *
   * @param sessionId the session id
   * @return whether it is live
   * @throws Exception when the store fails
   */
  boolean isLive(String sessionId) throws Exception;

  /**
   * Releases the fixture's resources after each test. A no-op by default.
   *
   * @throws Exception when cleanup fails
   */
  default void dispose() throws Exception {}
}
