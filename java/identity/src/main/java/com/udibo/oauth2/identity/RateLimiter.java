package com.udibo.oauth2.identity;

/**
 * The limiter every identity flow accepts. {@link DefaultRateLimiter} is the shipped fixed-window
 * implementation; implement this directly for a sliding window, a token bucket, IP reputation or a
 * limiter you already run. Prefer a {@link RateLimitStore} when you only need the fixed window
 * shared across instances: that seam swaps storage, not the algorithm.
 *
 * <p>A {@link #check} that throws is trapped by the flows: under enforcement it surfaces as a
 * {@code rate_limited} error (a broken limiter denies), and in log-only mode the attempt goes
 * through. An {@link IdentityException} it throws is passed on as it is.
 */
public interface RateLimiter {
  /**
   * Records a hit for {@code key} and reports whether it is within the limit.
   *
   * @param key the limiter key, such as {@code signin:<ip>}
   * @return the outcome
   * @throws Exception when the limiter fails
   */
  RateLimitResult check(String key) throws Exception;

  /**
   * Clears {@code key}'s counter, for example after a successful sign-in.
   *
   * @param key the limiter key
   * @throws Exception when the limiter fails
   */
  void reset(String key) throws Exception;
}
