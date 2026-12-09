package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Objects;

/**
 * A {@link RateLimitStore#increment} answer: the key's count inside its current window and when
 * that window ends.
 *
 * @param count hits counted in the window, this one included; at least 1
 * @param resetAt when the window ends; the same for every hit inside one window
 */
public record RateLimitWindow(long count, Instant resetAt) {
  /**
   * Checks the fields.
   *
   * @param count hits counted in the window, this one included; at least 1
   * @param resetAt when the window ends
   */
  public RateLimitWindow {
    if (count < 1) {
      throw new IllegalArgumentException("count must be at least 1, got " + count);
    }
    Objects.requireNonNull(resetAt, "resetAt");
  }
}
