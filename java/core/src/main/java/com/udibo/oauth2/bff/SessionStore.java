package com.udibo.oauth2.bff;

import java.time.Duration;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * Session persistence for the BFF.
 *
 * <p>A store is stateful (the cookie holds an id and the data lives on the server, as in {@link
 * MemorySessionStore} or a database-backed store of your own) or stateless (the cookie holds the
 * sealed data, as in {@link EncryptedCookieSessionStore}). {@code create} and {@code update} answer
 * the cookie value to set.
 *
 * <p>The optional capabilities are subinterfaces: {@link BoundedSessionStore}, {@link
 * RefreshLockStore} and {@link BackchannelLogoutStore}. A store that wraps another must implement
 * the ones the wrapped store has, or the BFF loses them. A raw "token in a cookie" store is
 * deliberately not shipped: a leaked log line holding the cookie would be a working bearer token.
 */
public interface SessionStore {
  /**
   * The default session lifetime, 14 days, shared by {@link EncryptedCookieSessionStore} and the
   * BFF, so a BFF built with neither configured has a cookie and a session that expire together.
   */
  Duration DEFAULT_SESSION_MAX_AGE = Duration.ofDays(14);

  /**
   * Stores a new session.
   *
   * @param data the session
   * @return the cookie value to set
   * @throws Exception when the store fails
   */
  String create(SessionData data) throws Exception;

  /**
   * The session {@code cookieValue} names.
   *
   * @param cookieValue the cookie value
   * @return the session, or {@code null} for an unknown, expired, malformed or foreign value (never
   *     an exception for a garbage cookie)
   * @throws Exception when the store fails
   */
  @Nullable SessionData read(String cookieValue) throws Exception;

  /**
   * Replaces the session's data. A stateful store refuses a missing, expired or revoked session
   * with an {@code invalid_grant} {@link com.udibo.oauth2.OAuth2Exception}, atomically: an update
   * never creates or restores a session.
   *
   * @param cookieValue the cookie value
   * @param data the new data
   * @return the cookie value to set, which a stateful store keeps and a stateless one changes
   * @throws Exception {@code invalid_grant} for a session that is gone, or a store failure
   */
  String update(String cookieValue, SessionData data) throws Exception;

  /**
   * Ends the session {@code cookieValue} names.
   *
   * @param cookieValue the cookie value
   * @throws Exception when the store fails
   */
  void destroy(String cookieValue) throws Exception;

  /**
   * Whether the cookie value is the whole session rather than an id, as in {@link
   * EncryptedCookieSessionStore}. The BFF then neither records the session for pending sign-ins nor
   * looks it up to replace it, since the server keeps nothing to destroy.
   *
   * @return {@code false} unless the store keeps the session in the cookie
   */
  default boolean keepsSessionInCookie() {
    return false;
  }

  /**
   * The age past which {@code store} stops honoring a session, when it is a {@link
   * BoundedSessionStore}. TypeScript's {@code sessionStoreMaxAgeMs}.
   *
   * @param store the store
   * @return the bound, or empty
   */
  static Optional<Duration> maxAgeOf(SessionStore store) {
    return store instanceof BoundedSessionStore bounded
        ? Optional.of(bounded.maxAge())
        : Optional.empty();
  }

  /**
   * Whether {@code store} can end sessions for a back-channel logout.
   *
   * @param store the store
   * @return whether it is a {@link BackchannelLogoutStore}
   */
  static boolean supportsBackchannelLogout(SessionStore store) {
    return store instanceof BackchannelLogoutStore;
  }

  /**
   * Whether {@code store} locks a session's refresh across instances.
   *
   * @param store the store
   * @return whether it is a {@link RefreshLockStore}
   */
  static boolean supportsRefreshLock(SessionStore store) {
    return store instanceof RefreshLockStore;
  }
}
