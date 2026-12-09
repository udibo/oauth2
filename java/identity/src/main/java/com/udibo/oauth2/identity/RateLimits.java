package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/** The throttle sequence the identity flows share. */
final class RateLimits {
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");

  private RateLimits() {}

  /**
   * Checks a limiter and, under enforcement, refuses an attempt past the limit. A no-op without a
   * limiter. A limiter that throws fails closed under enforcement and lets the attempt through in
   * log-only mode; an {@link IdentityException} it throws is passed on.
   *
   * @param limiter the limiter, or {@code null} for no throttle
   * @param key the limiter key
   * @param message the error message when the attempt is refused
   * @param mode whether a limited attempt is refused
   * @return the limiter's answer when the limit was hit, else {@code null}
   * @throws IdentityException {@code rate_limited} when the limit is hit under enforcement
   * @throws InterruptedException when the thread is interrupted inside the limiter
   */
  static @Nullable RateLimitResult enforce(
      @Nullable RateLimiter limiter, String key, String message, ProtectionMode mode)
      throws IdentityException, InterruptedException {
    if (limiter == null) {
      return null;
    }
    boolean enforce = mode == ProtectionMode.ENFORCE;
    RateLimitResult result;
    try {
      result = limiter.check(key);
    } catch (IdentityException | InterruptedException e) {
      throw e;
    } catch (Exception e) {
      if (!enforce) {
        LOG.log(
            System.Logger.Level.ERROR,
            "rate limiter check failed (log-only, allowing): {0}",
            e.getMessage());
        return null;
      }
      throw new IdentityException(IdentityErrorCode.RATE_LIMITED, message, e);
    }
    if (result.allowed()) {
      return null;
    }
    if (enforce) {
      throw new IdentityException(
          IdentityErrorCode.RATE_LIMITED, message, result.retryAfter(), null);
    }
    return result;
  }
}
