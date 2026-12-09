package com.udibo.oauth2.bff;

import com.udibo.oauth2.SessionState;
import java.util.List;
import java.util.Objects;

/**
 * The session a request carries, for a server-rendered page.
 *
 * @param state the session's state
 * @param setCookies the {@code Set-Cookie} values the response must carry, for example the deletion
 *     of an expired session's cookie
 */
public record SessionRead(SessionState state, List<String> setCookies) {
  /** Copies the cookie list. */
  public SessionRead {
    Objects.requireNonNull(state, "state");
    setCookies = List.copyOf(setCookies);
  }
}
