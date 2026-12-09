package com.udibo.oauth2;

import java.time.Clock;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A {@link DpopReplayStore} for one process. It forgets expired records as it goes and, past {@link
 * Builder#maxEntries}, refuses new proofs rather than forgetting live ones: failing closed beats
 * accepting a replay. Several instances need a shared store.
 */
public final class MemoryDpopReplayStore implements DpopReplayStore {
  /** Default cap on remembered proofs. */
  public static final int DEFAULT_MAX_ENTRIES = 100_000;

  private final ReentrantLock lock = new ReentrantLock();
  private final LinkedHashMap<String, Instant> spent = new LinkedHashMap<>();
  private final Clock clock;
  private final int maxEntries;

  private MemoryDpopReplayStore(Builder b) {
    this.clock = b.clock;
    this.maxEntries = b.maxEntries;
  }

  /**
   * A store with the defaults.
   *
   * @return the store
   */
  public static MemoryDpopReplayStore create() {
    return builder().build();
  }

  /**
   * A builder.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public boolean spend(String key, Instant expiresAt) {
    Instant now = clock.instant();
    lock.lock();
    try {
      Instant existing = spent.get(key);
      if (existing != null && now.isBefore(existing)) {
        return false;
      }
      if (existing == null && spent.size() >= maxEntries) {
        prune(now);
        if (spent.size() >= maxEntries) {
          return false;
        }
      }
      spent.put(key, expiresAt);
      return true;
    } finally {
      lock.unlock();
    }
  }

  private void prune(Instant now) {
    for (Iterator<Map.Entry<String, Instant>> it = spent.entrySet().iterator(); it.hasNext(); ) {
      if (!now.isBefore(it.next().getValue())) {
        it.remove();
      }
    }
  }

  @Override
  public String toString() {
    return "MemoryDpopReplayStore";
  }

  /** Builds a {@link MemoryDpopReplayStore}. */
  public static final class Builder {
    private Clock clock = Clock.systemUTC();
    private int maxEntries = DEFAULT_MAX_ENTRIES;

    private Builder() {}

    /**
     * The clock that decides when records expire.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * The most live records kept; past it new proofs are refused.
     *
     * @param maxEntries the cap, positive
     * @return this builder
     */
    public Builder maxEntries(int maxEntries) {
      if (maxEntries <= 0) {
        throw new IllegalArgumentException("maxEntries must be positive");
      }
      this.maxEntries = maxEntries;
      return this;
    }

    /**
     * Builds the store.
     *
     * @return the store
     */
    public MemoryDpopReplayStore build() {
      return new MemoryDpopReplayStore(this);
    }
  }
}
