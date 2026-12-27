package com.udibo.oauth2.bff;

import com.udibo.oauth2.Secret;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Which sessions a validated logout token targets.
 *
 * @param sub the OP subject: every session of {@code sub} when {@code sid} is {@code null}, and the
 *     sessions of {@code sub} that recorded no {@code sid} when it is given
 * @param sid the OP session id: the sessions with this {@code sid} when given
 */
public record LogoutCriteria(@Nullable String sub, @Nullable Secret sid) {
  /**
   * Whether these criteria name {@code data}: its OP session id equals {@code sid}, or, when there
   * is no {@code sid} or the session recorded none, its OP subject equals {@code sub}. The OP
   * subject is {@link SessionData#sub()}, falling back to {@code user.sub} for a session stored
   * before that field existed. A {@link BackchannelLogoutStore} that filters in its own query
   * applies the same rule.
   *
   * @param data the session
   * @return whether the logout token targets it
   */
  public boolean matches(SessionData data) {
    if (sid != null) {
      if (sid.isEmpty()) {
        return false;
      }
      if (data.sid() != null) {
        return sid.matches(data.sid());
      }
    }
    if (sub == null) {
      return false;
    }
    String subject = data.sub();
    if (subject == null) {
      Map<String, @Nullable Object> user = data.user();
      subject = user != null && user.get("sub") instanceof String s ? s : null;
    }
    return sub.equals(subject);
  }
}
