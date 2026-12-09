package com.udibo.oauth2.bff;

/**
 * A {@link SessionStore} that ends sessions by subject or OP session id, for an OpenID Connect
 * back-channel logout receiver. Stateful stores can; a stateless store such as {@link
 * EncryptedCookieSessionStore} cannot enumerate its sessions, so the BFF's back-channel route stays
 * unavailable with it.
 */
public interface BackchannelLogoutStore extends SessionStore {
  /**
   * Destroys the sessions with {@code criteria.sid()} when it is given, otherwise every session of
   * {@code criteria.sub()}. Back a persistent store with an index on both.
   *
   * @param criteria what the logout token names
   * @return how many sessions were destroyed
   * @throws Exception when the store fails
   */
  long destroyByLogout(LogoutCriteria criteria) throws Exception;
}
