package com.udibo.oauth2.bff;

import java.time.Duration;

/**
 * A {@link SessionStore} that enforces a maximum session age and says what it is. The BFF reads it
 * to refuse a session cookie that would die before the sessions this store keeps serving. Advertise
 * a bound only when {@code read} enforces it: the {@code session-store} contract suite checks.
 */
public interface BoundedSessionStore extends SessionStore {
  /**
   * The age past which this store stops honoring a session.
   *
   * @return the bound, longer than zero
   */
  Duration maxAge();
}
