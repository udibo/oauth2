package com.udibo.oauth2.identity;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The optional inputs of {@link PasskeyService#finishAuthentication}.
 *
 * @param userId the user this sign-in must belong to: required whenever a user is already
 *     identified (a second factor, a re-authentication). The ceremony must have been started for
 *     exactly this user; one started without a user is refused, so a person cannot answer someone
 *     else's challenge with their own passkey. {@code null} only for passkey sign-in
 * @param rateLimitKey the rate-limit key for a sign-in with no identified user, such as {@code
 *     <tenant>:<client ip>}. Without it only ceremonies bound to a user are throttled (per user);
 *     credential ids are never used as keys, since anyone who learns one could exhaust its owner's
 *     budget
 */
public record FinishPasskeyAuthentication(@Nullable String userId, @Nullable String rateLimitKey) {
  /** No identified user and no rate-limit key. */
  public static final FinishPasskeyAuthentication NONE =
      new FinishPasskeyAuthentication(null, null);

  /**
   * Requires the sign-in to belong to {@code userId}.
   *
   * @param userId the identified user
   * @return the options
   */
  public static FinishPasskeyAuthentication forUser(String userId) {
    return new FinishPasskeyAuthentication(Objects.requireNonNull(userId, "userId"), null);
  }

  /**
   * Throttles a sign-in with no identified user under {@code key}.
   *
   * @param key the rate-limit key
   * @return the options
   */
  public static FinishPasskeyAuthentication withRateLimitKey(String key) {
    return new FinishPasskeyAuthentication(null, Objects.requireNonNull(key, "key"));
  }
}
