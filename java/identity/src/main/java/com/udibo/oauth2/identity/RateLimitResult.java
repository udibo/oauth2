package com.udibo.oauth2.identity;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The outcome of {@link RateLimiter#check}.
 *
 * @param allowed whether this hit is within the limit
 * @param remaining hits left in the current window; 0 when blocked
 * @param resetAt when the window ends
 * @param retryAfter how long until the caller may retry; zero when allowed
 */
public record RateLimitResult(
    boolean allowed, long remaining, Instant resetAt, Duration retryAfter) {
  /**
   * Checks the fields.
   *
   * @param allowed whether this hit is within the limit
   * @param remaining hits left in the current window; not negative
   * @param resetAt when the window ends
   * @param retryAfter how long until the caller may retry; not negative
   */
  public RateLimitResult {
    if (remaining < 0) {
      throw new IllegalArgumentException("remaining must not be negative, got " + remaining);
    }
    Objects.requireNonNull(resetAt, "resetAt");
    if (Objects.requireNonNull(retryAfter, "retryAfter").isNegative()) {
      throw new IllegalArgumentException("retryAfter must not be negative, got " + retryAfter);
    }
  }
}
