package com.udibo.oauth2.bff;

import com.udibo.oauth2.Secret;

/**
 * The fence a {@link RefreshLockStore} hands the refresh it runs. It is current from when its call
 * takes the lock until the call releases it or another call takes it, and never current again after
 * that. Check currency in the store, by a compare-and-set on a lease token kept with the session
 * record, never by a timer in the holder: a holder that stalled cannot tell it lost the lock.
 */
public interface RefreshLease {
  /**
   * Writes the locked session like {@link SessionStore#update}, in one atomic step that also checks
   * this lease is current.
   *
   * @param data the new data
   * @return the cookie value to set
   * @throws Exception an {@code invalid_grant} {@link com.udibo.oauth2.OAuth2Exception} when the
   *     lease is no longer current or the session is gone (it never creates or restores a session),
   *     or a store failure
   */
  String update(SessionData data) throws Exception;

  /**
   * Destroys the locked session, in one atomic step, only while this lease is current and the
   * session still stores {@code refreshToken}. The BFF calls it after the authorization server
   * refused that refresh token.
   *
   * @param refreshToken the refresh token that was refused
   * @return whether the session was destroyed
   * @throws Exception when the store fails
   */
  boolean destroy(Secret refreshToken) throws Exception;
}
