package com.udibo.oauth2.identity;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A {@link RateLimitStore} in one process's memory, for a single process, tests and local
 * development. Counters are per process, so replicas do not share limits: back {@link
 * DefaultRateLimiter} with Redis or a database when more than one instance serves the flow. It
 * lives in the identity module, unlike the other memory stores, because {@code MfaService} and
 * {@code IdentityService} default to it, as in TypeScript.
 *
 * <p>Bounded on purpose: limiter keys are built from unauthenticated input, so the store holds at
 * most 10,000 windows by default. Past that it drops lapsed windows first, then the windows with
 * the fewest hits, so a flood of unique keys discards its own counters rather than one close to
 * blocking. An attacker able to push that many keys above a live counter's hit count can still
 * displace it. Every operation holds one lock, so each is atomic.
 */
public final class MemoryRateLimitStore implements RateLimitStore {
  /** The most windows held by default ({@code spec/identity.yaml} rate_store_max_entries). */
  public static final int DEFAULT_MAX_ENTRIES = 10_000;

  private static final int SWEEP_INTERVAL = 1_000;

  private static final class Bucket {
    long count;
    final Instant resetAt;

    Bucket(Instant resetAt) {
      this.resetAt = resetAt;
    }
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, Bucket> buckets = new HashMap<>();
  private final int maxEntries;
  private final int evictionTarget;
  private int writesSinceSweep;

  /** A store holding at most {@value #DEFAULT_MAX_ENTRIES} windows. */
  public MemoryRateLimitStore() {
    this(DEFAULT_MAX_ENTRIES);
  }

  /**
   * A store with its own capacity. Eviction trims to nine tenths of it.
   *
   * @param maxEntries the most windows held; positive
   */
  public MemoryRateLimitStore(int maxEntries) {
    if (maxEntries < 1) {
      throw new IllegalArgumentException("maxEntries must be positive, got " + maxEntries);
    }
    this.maxEntries = maxEntries;
    this.evictionTarget = maxEntries - maxEntries / 10;
  }

  /**
   * How many windows the store holds, never more than its capacity.
   *
   * @return the window count
   */
  public int size() {
    lock.lock();
    try {
      return buckets.size();
    } finally {
      lock.unlock();
    }
  }

  @Override
  public RateLimitWindow increment(String key, Duration window, Instant now) {
    lock.lock();
    try {
      Bucket bucket = buckets.get(key);
      if (bucket == null || !bucket.resetAt.isAfter(now)) {
        bucket = new Bucket(Instants.plus(now, window));
        buckets.put(key, bucket);
      }
      bucket.count++;
      RateLimitWindow result = new RateLimitWindow(bucket.count, bucket.resetAt);
      collect(now);
      return result;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void reset(String key) {
    lock.lock();
    try {
      buckets.remove(key);
    } finally {
      lock.unlock();
    }
  }

  private void collect(Instant now) {
    if (++writesSinceSweep >= SWEEP_INTERVAL) {
      dropLapsed(now);
    }
    if (buckets.size() <= maxEntries) {
      return;
    }
    dropLapsed(now);
    if (buckets.size() <= maxEntries) {
      return;
    }
    List<Map.Entry<String, Bucket>> ordered = new ArrayList<>(buckets.entrySet());
    ordered.sort(
        Comparator.comparingLong((Map.Entry<String, Bucket> e) -> e.getValue().count)
            .thenComparing(e -> e.getValue().resetAt));
    int drop = buckets.size() - evictionTarget;
    List<String> victims = new ArrayList<>(drop);
    for (int i = 0; i < drop; i++) {
      victims.add(ordered.get(i).getKey());
    }
    victims.forEach(buckets::remove);
  }

  private void dropLapsed(Instant now) {
    writesSinceSweep = 0;
    buckets.values().removeIf(bucket -> !bucket.resetAt.isAfter(now));
  }
}
