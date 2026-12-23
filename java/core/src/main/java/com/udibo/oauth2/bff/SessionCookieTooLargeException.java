package com.udibo.oauth2.bff;

import java.io.Serial;

/**
 * The session cookie would be larger than every browser stores, so the session cannot be kept in a
 * cookie. Most often the access token is too large, such as one signed with ML-DSA: issue the
 * client opaque access tokens, or use a stateful {@link SessionStore} that keeps tokens on the
 * server.
 */
public final class SessionCookieTooLargeException extends IllegalStateException {
  @Serial private static final long serialVersionUID = 1L;

  /** The cookie's name and value size in bytes. */
  private final int size;

  /** The largest name and value size the BFF sets. */
  private final int limit;

  /**
   * Creates the exception.
   *
   * @param size the cookie's name and value size in bytes
   * @param limit the largest size the BFF sets
   */
  public SessionCookieTooLargeException(int size, int limit) {
    super(
        "The session cookie would be "
            + size
            + " bytes, over the "
            + limit
            + "-byte limit for a cookie's name and value that every browser stores (RFC 6265"
            + " section 6.1 guarantees 4096 bytes with its attributes), so the browser would drop"
            + " it. The session store put the whole session in the cookie. Most often the access"
            + " token is too large, such as one signed with ML-DSA: issue this client opaque access"
            + " tokens, or use a stateful SessionStore that keeps tokens on the server and puts only"
            + " a session id in the cookie.");
    this.size = size;
    this.limit = limit;
  }

  /**
   * The cookie's name and value size in bytes.
   *
   * @return the size
   */
  public int size() {
    return size;
  }

  /**
   * The largest name and value size the BFF sets.
   *
   * @return the limit
   */
  public int limit() {
    return limit;
  }
}
