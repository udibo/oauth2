package com.udibo.oauth2.bff;

import org.jspecify.annotations.Nullable;

/**
 * A {@link SessionStore} that runs one token refresh at a time per session, across every instance
 * that shares it.
 *
 * <p>Without it, the BFF shares a refresh only between requests on one instance. Two instances that
 * refresh one session at once both spend its refresh token: against an authorization server that
 * rotates refresh tokens, the loser's exchange fails or trips reuse detection, and the user is
 * signed out. Implement it on any store more than one instance shares. {@link
 * EncryptedCookieSessionStore} cannot: its sessions live in each browser's cookie.
 */
public interface RefreshLockStore extends SessionStore {
  /**
   * The refresh a {@link RefreshLockStore} runs under its lock.
   *
   * @param <T> what the refresh answers
   */
  @FunctionalInterface
  interface LockedRefresh<T extends @Nullable Object> {
    /**
     * Runs the refresh.
     *
     * @param lease the fence for this call's writes
     * @return the refresh's answer
     * @throws Exception when the refresh fails
     */
    T run(RefreshLease lease) throws Exception;
  }

  /**
   * Runs {@code refresh} while no other call for the same {@code cookieValue}, on any instance,
   * holds the lock, and releases the lock when {@code refresh} returns or throws. Calls for other
   * sessions never wait on each other.
   *
   * <ul>
   *   <li>Key the lock as the store keys the session record (its digest, never the raw cookie
   *       value), and keep it beside the record so the lease's writes are one compare-and-set.
   *   <li>The lock must not block {@code read}, {@code update} or {@code destroy}: {@code refresh}
   *       uses them.
   *   <li>Pass {@code refresh} a {@link RefreshLease} that acts only while this call holds the
   *       lock.
   *   <li>A lock that expires when its holder dies must outlast the longest refresh (with a cold
   *       discovery cache about 30 seconds) plus the store's own I/O.
   *   <li>Never hold a database transaction open across {@code refresh}: it spans a network call.
   * </ul>
   *
   * @param <T> what the refresh answers
   * @param cookieValue the session's cookie value
   * @param refresh the refresh to run
   * @return what {@code refresh} answered
   * @throws Exception what {@code refresh} threw, or a failure to take the lock within a bound the
   *     store chooses (the BFF then answers 502 {@code temporarily_unavailable} and keeps the
   *     session)
   */
  <T extends @Nullable Object> T withRefreshLock(String cookieValue, LockedRefresh<T> refresh)
      throws Exception;
}
