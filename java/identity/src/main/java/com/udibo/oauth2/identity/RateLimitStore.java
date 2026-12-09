package com.udibo.oauth2.identity;

import java.time.Duration;
import java.time.Instant;

/**
 * Counter storage for {@link DefaultRateLimiter}. Back it with Redis or a database every instance
 * shares, or use {@code MemoryRateLimitStore} from the testing artifact for one process, tests and
 * local development.
 *
 * <p>Key cardinality is caller-controlled and often built from unauthenticated request input, so
 * bound what you keep: a TTL per key on Redis, a scheduled delete past {@code resetAt} on SQL.
 */
public interface RateLimitStore {
  /**
   * Counts a hit for {@code key} inside its current window. Starts a fresh window (count 1, ending
   * at {@code now + window}) when none is active, and reports the same end for every hit inside one
   * window: a window that slid forward on each hit would never end under sustained traffic.
   *
   * <p>Must be atomic (a single statement or compare-and-set in a shared store). A
   * read-modify-write lets concurrent attempts share a count and slip past the threshold, which is
   * the burst the limiter exists to catch.
   *
   * @param key the limiter key
   * @param window the window length
   * @param now the current time
   * @return the new count and when the window ends
   * @throws Exception when the store fails; the limiter then fails closed
   */
  RateLimitWindow increment(String key, Duration window, Instant now) throws Exception;

  /**
   * Clears {@code key}'s counter, for example after a successful sign-in. A no-op for a key with no
   * counter.
   *
   * @param key the limiter key
   * @throws Exception when the store fails
   */
  void reset(String key) throws Exception;
}
