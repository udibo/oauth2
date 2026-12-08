package com.udibo.oauth2;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * What an {@link OAuth2Client} reports about its session, for a user interface.
 *
 * @param isAuthenticated whether a session is active
 * @param user the user's claims (verified ID token claims or UserInfo), unmodifiable, or {@code
 *     null} when unknown
 * @param sessionExpiresIn time until the access token expires: zero when only a refresh token is
 *     left, {@code null} when unknown
 * @param logoutUrl a URL that ends the session, or {@code null} when the client offers none (a
 *     direct client signs out with {@link OAuth2Client#logout})
 */
public record SessionState(
    boolean isAuthenticated,
    @Nullable Map<String, @Nullable Object> user,
    @Nullable Duration sessionExpiresIn,
    @Nullable String logoutUrl) {
  /** The signed-out state. */
  public static final SessionState SIGNED_OUT = new SessionState(false, null, null, null);

  /** Copies {@code user}. */
  public SessionState {
    if (user != null) {
      Map<String, @Nullable Object> copy = new LinkedHashMap<>(user);
      user = Collections.unmodifiableMap(copy);
    }
  }
}
