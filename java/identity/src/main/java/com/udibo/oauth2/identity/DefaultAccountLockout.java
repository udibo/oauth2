package com.udibo.oauth2.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The shipped consecutive-failure lockout: {@code maxAttempts} counted attempts (10 by default)
 * lock the account for {@code lockDuration} (15 minutes by default). Counts and locks live in a
 * {@link LockoutStore} every instance shares.
 */
public final class DefaultAccountLockout implements AccountLockout {
  /** Consecutive failures that lock an account by default ({@code spec/identity.yaml}). */
  public static final int DEFAULT_MAX_ATTEMPTS = 10;

  /** How long a lockout lasts by default ({@code spec/identity.yaml}). */
  public static final Duration DEFAULT_LOCK_DURATION = Duration.ofMinutes(15);

  private final int maxAttempts;
  private final Duration lockDuration;
  private final LockoutStore store;
  private final Clock clock;

  private DefaultAccountLockout(Builder builder) {
    this.maxAttempts = builder.maxAttempts;
    this.lockDuration = builder.lockDuration;
    this.store = builder.store;
    this.clock = builder.clock;
  }

  /**
   * Starts a lockout over a store.
   *
   * @param store storage every instance shares, or {@code MemoryLockoutStore} for one process
   * @return a builder
   */
  public static Builder builder(LockoutStore store) {
    return new Builder(store);
  }

  /**
   * The threshold.
   *
   * @return the consecutive attempts that lock an account
   */
  public int maxAttempts() {
    return maxAttempts;
  }

  /**
   * The lock length.
   *
   * @return how long a lock lasts
   */
  public Duration lockDuration() {
    return lockDuration;
  }

  @Override
  public LockoutStatus status(String userId) throws Exception {
    Instant now = clock.instant();
    LockoutRecord record = store.get(userId, now);
    if (record == null) {
      return new LockoutStatus(false, 0, null);
    }
    Instant lockedUntil = record.lockedUntil();
    boolean locked = lockedUntil != null && lockedUntil.isAfter(now);
    return new LockoutStatus(locked, record.failures(), locked ? lockedUntil : null);
  }

  @Override
  public LockoutAttempt reserveAttempt(String userId) throws Exception {
    return count(userId, clock.instant(), false);
  }

  @Override
  public boolean releaseAttempt(String userId) throws Exception {
    store.release(userId, maxAttempts, clock.instant());
    return true;
  }

  @Override
  public void reset(String userId) throws Exception {
    store.clear(userId);
  }

  private LockoutAttempt count(String userId, Instant now, boolean recounted) throws Exception {
    LockoutRecord record = store.increment(userId, now);
    int failures = record.failures();
    Instant current = record.lockedUntil();
    if (current != null && current.isAfter(now)) {
      return new LockoutAttempt(failures, true, false, current);
    }
    if (failures < maxAttempts) {
      return LockoutAttempt.unlocked(failures);
    }
    @Nullable Instant lockedUntil =
        store.lock(userId, failures, Instants.plus(now, lockDuration), now);
    if (lockedUntil == null) {
      // A sign-in cleared the count between the increment and the lock: count once more.
      return recounted ? LockoutAttempt.unlocked(failures) : count(userId, now, true);
    }
    return new LockoutAttempt(failures, true, failures == maxAttempts, lockedUntil);
  }

  @Override
  public String toString() {
    return "DefaultAccountLockout[maxAttempts="
        + maxAttempts
        + ", lockDuration="
        + lockDuration
        + "]";
  }

  /** Configures a {@link DefaultAccountLockout}. */
  public static final class Builder {
    private final LockoutStore store;
    private int maxAttempts = DEFAULT_MAX_ATTEMPTS;
    private Duration lockDuration = DEFAULT_LOCK_DURATION;
    private Clock clock = Clock.systemUTC();

    private Builder(LockoutStore store) {
      this.store = Objects.requireNonNull(store, "store");
    }

    /**
     * Sets the consecutive attempts that lock an account (default 10).
     *
     * @param maxAttempts the threshold, at least 1
     * @return this builder
     */
    public Builder maxAttempts(int maxAttempts) {
      if (maxAttempts < 1) {
        throw new IllegalArgumentException("maxAttempts must be at least 1");
      }
      this.maxAttempts = maxAttempts;
      return this;
    }

    /**
     * Sets how long a lock lasts (default 15 minutes).
     *
     * @param lockDuration the lock length, positive
     * @return this builder
     */
    public Builder lockDuration(Duration lockDuration) {
      if (lockDuration.isNegative() || lockDuration.isZero()) {
        throw new IllegalArgumentException("lockDuration must be positive");
      }
      this.lockDuration = lockDuration;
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
     * Builds the lockout.
     *
     * @return the lockout
     */
    public DefaultAccountLockout build() {
      return new DefaultAccountLockout(this);
    }
  }
}
