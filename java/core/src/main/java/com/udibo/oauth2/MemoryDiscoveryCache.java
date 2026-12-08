package com.udibo.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory {@link DiscoveryCache}: entries with a lifetime, least-recently-used eviction and
 * one load per issuer at a time, so a burst of requests against a cold issuer fetches once.
 * Failures are never cached.
 *
 * <p>No thread is started: the first caller for an issuer runs {@code load} on its own thread, and
 * callers that arrive meanwhile wait for its result. A waiting caller that is interrupted throws
 * {@link InterruptedException} and the load carries on for the others. If the loading caller is
 * itself interrupted, its load is abandoned and a waiting caller starts a new one, so no caller
 * receives another caller's cancellation.
 *
 * <p>Construct one per process (or per trust boundary) and give it to every client that should
 * share it. The JSON text it stores is immutable, so no reader can change what another reads.
 */
public final class MemoryDiscoveryCache implements DiscoveryCache {
  /** Default entry lifetime, one hour. */
  public static final Duration DEFAULT_TTL = Duration.ofHours(1);

  /** Default number of issuers held. */
  public static final int DEFAULT_MAX_ENTRIES = 100;

  private final @Nullable Duration ttl;
  private final int maxEntries;
  private final Clock clock;
  private final ReentrantLock lock = new ReentrantLock();
  private final LinkedHashMap<String, DiscoveryEntry> entries =
      new LinkedHashMap<>(16, 0.75f, true);
  private final Map<String, CompletableFuture<DiscoveryEntry>> loading = new HashMap<>();

  private MemoryDiscoveryCache(Builder builder) {
    this.ttl = builder.ttl;
    this.maxEntries = builder.maxEntries;
    this.clock = builder.clock;
  }

  /**
   * A cache with the default lifetime and size, on the system clock.
   *
   * @return the cache
   */
  public static MemoryDiscoveryCache create() {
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

  /** Configures a {@link MemoryDiscoveryCache}. */
  public static final class Builder {
    private @Nullable Duration ttl = DEFAULT_TTL;
    private int maxEntries = DEFAULT_MAX_ENTRIES;
    private Clock clock = Clock.systemUTC();

    private Builder() {}

    /**
     * How long an entry stays fresh.
     *
     * @param ttl a positive lifetime
     * @return this builder
     * @throws IllegalArgumentException when the lifetime is not positive
     */
    public Builder ttl(Duration ttl) {
      if (ttl.isNegative() || ttl.isZero()) {
        throw new IllegalArgumentException("ttl must be positive");
      }
      this.ttl = ttl;
      return this;
    }

    /**
     * Keeps entries until they are evicted, deleted or cleared.
     *
     * @return this builder
     */
    public Builder neverExpire() {
      this.ttl = null;
      return this;
    }

    /**
     * The most issuers held. Expired entries go first, then the least recently used.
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
     * The time source for entry expiry.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * The cache.
     *
     * @return the cache
     */
    public MemoryDiscoveryCache build() {
      return new MemoryDiscoveryCache(this);
    }
  }

  /**
   * The fresh entry for an issuer, the result of the load already running for it, or the result of
   * {@code load}. Trailing slashes on the issuer are insignificant. A hit counts as a use for
   * eviction.
   */
  @Override
  public DiscoveryEntry resolve(String issuer, Loader load) throws Exception {
    String key = normalize(issuer);
    while (true) {
      CompletableFuture<DiscoveryEntry> pending;
      boolean leader = false;
      lock.lock();
      try {
        DiscoveryEntry entry = entries.get(key);
        if (entry != null) {
          if (entry.expiresAt().isAfter(clock.instant())) {
            return entry;
          }
          entries.remove(key);
        }
        pending = loading.get(key);
        if (pending == null) {
          pending = new CompletableFuture<>();
          loading.put(key, pending);
          leader = true;
        }
      } finally {
        lock.unlock();
      }
      if (leader) {
        return lead(key, load, pending);
      }
      try {
        return pending.get();
      } catch (ExecutionException e) {
        Throwable cause = e.getCause();
        if (cause instanceof Abandoned) {
          continue;
        }
        if (cause instanceof Exception exception) {
          throw exception;
        }
        if (cause instanceof Error error) {
          throw error;
        }
        throw e;
      }
    }
  }

  private DiscoveryEntry lead(String key, Loader load, CompletableFuture<DiscoveryEntry> pending)
      throws Exception {
    String metadata;
    try {
      metadata = load.load();
    } catch (InterruptedException e) {
      settle(key, pending);
      pending.completeExceptionally(new Abandoned());
      throw e;
    } catch (Exception | Error e) {
      settle(key, pending);
      pending.completeExceptionally(e);
      throw e;
    }
    DiscoveryEntry entry;
    lock.lock();
    try {
      Instant now = clock.instant();
      entry = new DiscoveryEntry(metadata, ttl == null ? Instant.MAX : expiry(now, ttl));
      entries.put(key, entry);
      prune(now);
      loading.remove(key, pending);
    } finally {
      lock.unlock();
    }
    pending.complete(entry);
    return entry;
  }

  private void settle(String key, CompletableFuture<DiscoveryEntry> pending) {
    lock.lock();
    try {
      loading.remove(key, pending);
    } finally {
      lock.unlock();
    }
  }

  private static Instant expiry(Instant now, Duration ttl) {
    try {
      return now.plus(ttl);
    } catch (ArithmeticException | java.time.DateTimeException e) {
      return Instant.MAX;
    }
  }

  private void prune(Instant now) {
    entries.values().removeIf(entry -> !entry.expiresAt().isAfter(now));
    Iterator<String> oldest = entries.keySet().iterator();
    while (entries.size() > maxEntries && oldest.hasNext()) {
      oldest.next();
      oldest.remove();
    }
  }

  /**
   * Drops the entry for an issuer, so the next call loads again.
   *
   * @param issuer the issuer identifier
   */
  public void delete(String issuer) {
    lock.lock();
    try {
      entries.remove(normalize(issuer));
    } finally {
      lock.unlock();
    }
  }

  /** Drops every entry. A load already running still settles for its callers and is stored. */
  public void clear() {
    lock.lock();
    try {
      entries.clear();
    } finally {
      lock.unlock();
    }
  }

  private static String normalize(String issuer) {
    int end = issuer.length();
    while (end > 0 && issuer.charAt(end - 1) == '/') {
      end--;
    }
    return issuer.substring(0, end);
  }

  /** The loading caller was interrupted; a waiting caller loads again. */
  private static final class Abandoned extends Exception {
    private static final long serialVersionUID = 1L;

    Abandoned() {
      super("discovery load abandoned", null, false, false);
    }
  }
}
