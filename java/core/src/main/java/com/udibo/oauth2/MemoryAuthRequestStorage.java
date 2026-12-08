package com.udibo.oauth2;

import java.time.Clock;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A bounded, process-local {@link AuthRequestStorage} for one process, tests and local development.
 *
 * <p>A write at capacity drops expired records, then evicts the oldest-written ones, so a burst of
 * sign-in starts can neither grow the process nor block new sign-ins. The cap protects memory, not
 * sign-in: about {@code maxEntries} anonymous starts evict every real user's pending sign-in, whose
 * callback then fails with an unknown {@code state}. A deployment with more than one instance needs
 * storage every instance shares.
 *
 * <p>The store is shared between users, so {@link #clear()} removes only expired records. {@link
 * #get(String)} and {@link #take(String)} return {@code null} for an expired record and remove it.
 */
public final class MemoryAuthRequestStorage implements AuthRequestStorage {
  /** Default number of records held, 1000. */
  public static final int DEFAULT_MAX_ENTRIES = 1000;

  private final int maxEntries;
  private final Clock clock;
  private final ReentrantLock lock = new ReentrantLock();
  private final LinkedHashMap<String, AuthRequestRecord> records = new LinkedHashMap<>();

  private MemoryAuthRequestStorage(Builder builder) {
    this.maxEntries = builder.maxEntries;
    this.clock = builder.clock;
  }

  /**
   * A store with the default capacity, on the system clock.
   *
   * @return the store
   */
  public static MemoryAuthRequestStorage create() {
    return builder().build();
  }

  /**
   * A builder starting from the defaults.
   *
   * @return the builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /** Configures a {@link MemoryAuthRequestStorage}. */
  public static final class Builder {
    private int maxEntries = DEFAULT_MAX_ENTRIES;
    private Clock clock = Clock.systemUTC();

    private Builder() {}

    /**
     * The most records held at once.
     *
     * @param maxEntries a positive count
     * @return this builder
     * @throws IllegalArgumentException when the count is not positive
     */
    public Builder maxEntries(int maxEntries) {
      if (maxEntries <= 0) {
        throw new IllegalArgumentException("maxEntries must be positive");
      }
      this.maxEntries = maxEntries;
      return this;
    }

    /**
     * The time source for record expiry.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * The store.
     *
     * @return the store
     */
    public MemoryAuthRequestStorage build() {
      return new MemoryAuthRequestStorage(this);
    }
  }

  @Override
  public @Nullable AuthRequestRecord get(String state) {
    return read(state, false);
  }

  /**
   * Stores the record, first dropping expired records and then the oldest-written ones when the
   * store is full.
   *
   * @throws IllegalArgumentException when {@code state} is empty
   */
  @Override
  public void set(String state, AuthRequestRecord record) {
    if (state.isEmpty()) {
      throw new IllegalArgumentException("state must not be empty");
    }
    lock.lock();
    try {
      records.remove(state);
      if (records.size() >= maxEntries) {
        prune(clock.instant());
      }
      Iterator<String> oldest = records.keySet().iterator();
      while (records.size() >= maxEntries) {
        oldest.next();
        oldest.remove();
      }
      records.put(state, record);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public @Nullable AuthRequestRecord take(String state) {
    return read(state, true);
  }

  @Override
  public void delete(String state) {
    lock.lock();
    try {
      records.remove(state);
    } finally {
      lock.unlock();
    }
  }

  /** Removes expired records and keeps every record still inside its lifetime. */
  @Override
  public void clear() {
    lock.lock();
    try {
      prune(clock.instant());
    } finally {
      lock.unlock();
    }
  }

  private @Nullable AuthRequestRecord read(String state, boolean take) {
    lock.lock();
    try {
      AuthRequestRecord record = records.get(state);
      if (record == null) {
        return null;
      }
      boolean live = record.isLive(clock.instant());
      if (take || !live) {
        records.remove(state);
      }
      return live ? record : null;
    } finally {
      lock.unlock();
    }
  }

  private void prune(Instant now) {
    Iterator<Map.Entry<String, AuthRequestRecord>> it = records.entrySet().iterator();
    while (it.hasNext()) {
      if (!it.next().getValue().isLive(now)) {
        it.remove();
      }
    }
  }
}
