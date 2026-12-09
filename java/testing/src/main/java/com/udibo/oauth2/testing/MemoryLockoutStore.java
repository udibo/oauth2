package com.udibo.oauth2.testing;

import com.udibo.oauth2.identity.LockoutRecord;
import com.udibo.oauth2.identity.LockoutStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A {@link LockoutStore} in one process's memory, for tests and local development. Records that
 * stay idle and unlocked past the time to live (24 hours by default) are dropped, and the store
 * holds at most 10,000 records by default: past that it drops expired records, then unlocked ones
 * with the fewest failures, then the earliest lock ends, never the record just written. Every
 * operation holds one lock, so each is atomic.
 */
public final class MemoryLockoutStore implements LockoutStore {
  /** How long an idle, unlocked record is kept by default ({@code spec/identity.yaml}). */
  public static final Duration DEFAULT_TTL = Duration.ofHours(24);

  /** The most records held by default ({@code spec/identity.yaml}). */
  public static final int DEFAULT_MAX_ENTRIES = 10_000;

  private static final int SWEEP_INTERVAL = 1_000;

  private static final class Entry {
    LockoutRecord record;
    Instant touchedAt;

    Entry(LockoutRecord record, Instant touchedAt) {
      this.record = record;
      this.touchedAt = touchedAt;
    }
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, Entry> entries = new LinkedHashMap<>();
  private final Duration ttl;
  private final int maxEntries;
  private final Clock clock;
  private int writesSinceSweep;

  /** A store with the defaults and the system clock. */
  public MemoryLockoutStore() {
    this(DEFAULT_TTL, DEFAULT_MAX_ENTRIES, Clock.systemUTC());
  }

  /**
   * A store with its own limits.
   *
   * @param ttl how long an idle, unlocked record is kept; positive
   * @param maxEntries the most records held; positive
   * @param clock the clock {@link #set} stamps new records with
   */
  public MemoryLockoutStore(Duration ttl, int maxEntries, Clock clock) {
    if (ttl.isNegative() || ttl.isZero()) {
      throw new IllegalArgumentException("ttl must be positive, got " + ttl);
    }
    if (maxEntries < 1) {
      throw new IllegalArgumentException("maxEntries must be positive, got " + maxEntries);
    }
    this.ttl = ttl;
    this.maxEntries = maxEntries;
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  /**
   * How many records the store holds, expired ones included until they are swept.
   *
   * @return the record count
   */
  public int size() {
    lock.lock();
    try {
      return entries.size();
    } finally {
      lock.unlock();
    }
  }

  @Override
  public @Nullable LockoutRecord get(String userId, Instant now) {
    lock.lock();
    try {
      Entry entry = entries.get(userId);
      if (entry != null && expired(entry, now)) {
        entries.remove(userId);
        return null;
      }
      return entry == null ? null : entry.record;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public LockoutRecord increment(String userId, Instant now) {
    lock.lock();
    try {
      Entry entry = entries.get(userId);
      LockoutRecord record = entry != null && !expired(entry, now) ? entry.record : null;
      Instant lockedUntil = record == null ? null : record.lockedUntil();
      boolean lockExpired = lockedUntil != null && !lockedUntil.isAfter(now);
      LockoutRecord next =
          record != null && !lockExpired
              ? new LockoutRecord(record.failures() + 1, lockedUntil)
              : LockoutRecord.unlocked(1);
      entries.put(userId, new Entry(next, now));
      collect(userId, now);
      return next;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void set(String userId, LockoutRecord record) {
    lock.lock();
    try {
      Entry entry = entries.get(userId);
      Instant touchedAt = entry == null ? clock.instant() : entry.touchedAt;
      entries.put(userId, new Entry(record, touchedAt));
      collect(userId, touchedAt);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public @Nullable Instant lock(String userId, int failures, Instant lockedUntil, Instant now) {
    lock.lock();
    try {
      Entry entry = entries.get(userId);
      if (entry == null || expired(entry, now) || entry.record.failures() < failures) {
        return null;
      }
      Instant active = lockEnd(entry, now);
      if (active != null) {
        return active;
      }
      entry.record = new LockoutRecord(entry.record.failures(), lockedUntil);
      return lockedUntil;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void release(String userId, int maxAttempts, Instant now) {
    lock.lock();
    try {
      Entry entry = entries.get(userId);
      if (entry == null || expired(entry, now)) {
        return;
      }
      Instant lockedUntil = entry.record.lockedUntil();
      if (lockedUntil != null && !lockedUntil.isAfter(now)) {
        return;
      }
      int failures = entry.record.failures() - 1;
      if (failures <= 0) {
        entries.remove(userId);
      } else {
        entry.record =
            new LockoutRecord(
                failures, lockedUntil != null && failures >= maxAttempts ? lockedUntil : null);
      }
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void clear(String userId) {
    lock.lock();
    try {
      entries.remove(userId);
    } finally {
      lock.unlock();
    }
  }

  private boolean expired(Entry entry, Instant now) {
    Instant lockedUntil = entry.record.lockedUntil();
    if (lockedUntil != null && lockedUntil.isAfter(now)) {
      return false;
    }
    return Duration.between(entry.touchedAt, now).compareTo(ttl) >= 0;
  }

  private void collect(String written, Instant now) {
    if (++writesSinceSweep >= SWEEP_INTERVAL) {
      dropExpired(now);
    }
    if (entries.size() <= maxEntries) {
      return;
    }
    dropExpired(now);
    while (entries.size() > maxEntries) {
      String victim = evictionCandidate(written, now);
      if (victim == null) {
        return;
      }
      entries.remove(victim);
    }
  }

  private void dropExpired(Instant now) {
    writesSinceSweep = 0;
    for (Iterator<Entry> it = entries.values().iterator(); it.hasNext(); ) {
      if (expired(it.next(), now)) {
        it.remove();
      }
    }
  }

  private @Nullable String evictionCandidate(String written, Instant now) {
    Map.Entry<String, Entry> victim = null;
    for (Map.Entry<String, Entry> candidate : entries.entrySet()) {
      if (candidate.getKey().equals(written)) {
        continue;
      }
      if (victim == null || evictsBefore(candidate.getValue(), victim.getValue(), now)) {
        victim = candidate;
      }
    }
    return victim == null ? null : victim.getKey();
  }

  private static @Nullable Instant lockEnd(Entry entry, Instant now) {
    Instant lockedUntil = entry.record.lockedUntil();
    return lockedUntil != null && lockedUntil.isAfter(now) ? lockedUntil : null;
  }

  private static boolean evictsBefore(Entry a, Entry b, Instant now) {
    Instant aLock = lockEnd(a, now);
    Instant bLock = lockEnd(b, now);
    if (aLock == null && bLock != null) {
      return true;
    }
    if (aLock != null && bLock == null) {
      return false;
    }
    if (aLock != null && bLock != null) {
      return aLock.isBefore(bLock);
    }
    if (a.record.failures() != b.record.failures()) {
      return a.record.failures() < b.record.failures();
    }
    return a.touchedAt.isBefore(b.touchedAt);
  }
}
