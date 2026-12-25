package com.udibo.oauth2.identity;

import java.time.Duration;
import org.jspecify.annotations.Nullable;

/** The throttle sequence the identity flows share. */
final class RateLimits {
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");

  private RateLimits() {}

  /** Builds a flow's {@code *.rate_limited} event. */
  @FunctionalInterface
  interface RateLimitedEvent {
    IdentityEvent create(Duration retryAfter, boolean enforced);
  }

  static @Nullable RateLimitResult enforce(
      @Nullable RateLimiter limiter, String key, String message, ProtectionMode mode)
      throws IdentityException, InterruptedException {
    return enforce(limiter, key, message, mode, null, null, "identity");
  }

  /**
   * Checks a limiter and, under enforcement, refuses an attempt past the limit. A no-op without a
   * limiter. A limiter that throws fails closed under enforcement and lets the attempt through in
   * log-only mode; an {@link IdentityException} it throws is passed on.
   *
   * @param limiter the limiter, or {@code null} for no throttle
   * @param key the limiter key
   * @param message the error message when the attempt is refused
   * @param mode whether a limited attempt is refused
   * @param event builds the event emitted when the limit is hit, or {@code null} for none
   * @param hook the event hook, or {@code null}
   * @param label the flow, for the hook's failure log
   * @return the limiter's answer when the limit was hit, else {@code null}
   * @throws IdentityException {@code rate_limited} when the limit is hit under enforcement
   * @throws InterruptedException when the thread is interrupted inside the limiter
   */
  static @Nullable RateLimitResult enforce(
      @Nullable RateLimiter limiter,
      String key,
      String message,
      ProtectionMode mode,
      @Nullable RateLimitedEvent event,
      @Nullable IdentityEventHook hook,
      String label)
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
    if (event != null) {
      IdentityEvents.dispatch(hook, label, event.create(result.retryAfter(), enforce));
    }
    if (enforce) {
      throw new IdentityException(
          IdentityErrorCode.RATE_LIMITED, message, result.retryAfter(), null);
    }
    return result;
  }

  /** Clears a key's window. A no-op without a limiter; a failure is logged, naming the flow. */
  static void reset(@Nullable RateLimiter limiter, String key, String label)
      throws InterruptedException {
    if (limiter == null) {
      return;
    }
    try {
      limiter.reset(key);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "{0} rate-limit reset failed; the window stays filled until it lapses: {1}",
          label,
          e.getClass().getName());
    }
  }
}
