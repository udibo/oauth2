package com.udibo.oauth2.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * The shipped fixed-window {@link RateLimiter}: at most {@code limit} hits (10 by default) per key
 * per window (15 minutes by default), counted in a {@link RateLimitStore}. The limit only holds if
 * every instance that serves the flow counts in the same store.
 */
public final class DefaultRateLimiter implements RateLimiter {
  /** Hits a key may make per window by default ({@code spec/identity.yaml}). */
  public static final int DEFAULT_LIMIT = 10;

  /** The default window ({@code spec/identity.yaml}). */
  public static final Duration DEFAULT_WINDOW = Duration.ofMinutes(15);

  private final long limit;
  private final Duration window;
  private final RateLimitStore store;
  private final Clock clock;

  private DefaultRateLimiter(Builder builder) {
    this.limit = builder.limit;
    this.window = builder.window;
    this.store = builder.store;
    this.clock = builder.clock;
  }

  /**
   * Starts a limiter over a store.
   *
   * @param store storage every instance shares, or {@code MemoryRateLimitStore} for one process
   * @return a builder
   */
  public static Builder builder(RateLimitStore store) {
    return new Builder(store);
  }

  /**
   * The limit.
   *
   * @return hits allowed per window
   */
  public long limit() {
    return limit;
  }

  /**
   * The window.
   *
   * @return the window length
   */
  public Duration window() {
    return window;
  }

  @Override
  public RateLimitResult check(String key) throws Exception {
    Instant now = clock.instant();
    RateLimitWindow counted = store.increment(key, window, now);
    boolean allowed = counted.count() <= limit;
    Duration retryAfter = Duration.ZERO;
    if (!allowed && counted.resetAt().isAfter(now)) {
      retryAfter = Duration.between(now, counted.resetAt());
    }
    return new RateLimitResult(
        allowed, Math.max(0, limit - counted.count()), counted.resetAt(), retryAfter);
  }

  @Override
  public void reset(String key) throws Exception {
    store.reset(key);
  }

  @Override
  public String toString() {
    return "DefaultRateLimiter[limit=" + limit + ", window=" + window + "]";
  }

  /** Configures a {@link DefaultRateLimiter}. */
  public static final class Builder {
    private final RateLimitStore store;
    private long limit = DEFAULT_LIMIT;
    private Duration window = DEFAULT_WINDOW;
    private Clock clock = Clock.systemUTC();

    private Builder(RateLimitStore store) {
      this.store = Objects.requireNonNull(store, "store");
    }

    /**
     * Sets the hits allowed per window (default 10).
     *
     * @param limit the limit, at least 1
     * @return this builder
     */
    public Builder limit(long limit) {
      if (limit < 1) {
        throw new IllegalArgumentException("limit must be at least 1, got " + limit);
      }
      this.limit = limit;
      return this;
    }

    /**
     * Sets the window length (default 15 minutes).
     *
     * @param window the window, positive
     * @return this builder
     */
    public Builder window(Duration window) {
      if (window.isNegative() || window.isZero()) {
        throw new IllegalArgumentException("window must be positive, got " + window);
      }
      this.window = window;
      return this;
    }

    /**
     * Sets the clock (default the system clock).
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the limiter.
     *
     * @return the limiter
     */
    public DefaultRateLimiter build() {
      return new DefaultRateLimiter(this);
    }
  }
}
