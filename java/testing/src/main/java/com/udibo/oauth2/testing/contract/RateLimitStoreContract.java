package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.RateLimitStore;
import com.udibo.oauth2.identity.RateLimitWindow;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code rate-limit-store} contract suite ({@code
 * conformance/contracts/rate-limit-store.yaml}). Implement it in a test class whose {@link
 * #newStore()} returns a fresh, empty store.
 *
 * <p>The limiter allows or denies on the count {@code increment} answers, so a store that lets two
 * concurrent attempts read the same count raises the threshold by the burst the limiter exists to
 * catch. That is the case this suite exists for.
 */
public interface RateLimitStoreContract {
  /** The key most cases count under. */
  String KEY = "signin:1.2.3.4";

  /** A second key, to check counters stay apart. */
  String OTHER_KEY = "signin:5.6.7.8";

  /** The window the cases pass. */
  Duration WINDOW = Duration.ofMinutes(1);

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  RateLimitStore newStore() throws Exception;

  /**
   * The clock the cases read the current time from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * How far {@code resetAt} may sit from {@code now + window}: headroom for a backend that rounds a
   * TTL (Redis rounds to whole seconds). One second by default.
   *
   * @return the tolerance
   */
  default Duration resetAtTolerance() {
    return Duration.ofSeconds(1);
  }

  private void assertEndsNear(Instant expected, Instant actual) {
    Duration off = Duration.between(expected, actual).abs();
    assertTrue(
        off.compareTo(resetAtTolerance()) <= 0,
        "the window should end at " + expected + " but ends at " + actual);
  }

  /**
   * Opens a window at count 1 that ends one window from now.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: opens a window at count 1 that ends one window from now"
          + " [contract:rate-limit-store/increment/opens-window-count-1-ends]")
  default void incrementOpensWindowCount1Ends() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    RateLimitWindow result = store.increment(KEY, WINDOW, now);
    assertEquals(1, result.count());
    assertEndsNear(now.plus(WINDOW), result.resetAt());
  }

  /**
   * Counts up within the window without moving its end.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: counts up within the window without moving its end"
          + " [contract:rate-limit-store/increment/counts-up-within-window-without]")
  default void incrementCountsUpWithinWindowWithout() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    RateLimitWindow first = store.increment(KEY, WINDOW, now);
    RateLimitWindow second = store.increment(KEY, WINDOW, now.plusMillis(10));
    RateLimitWindow third = store.increment(KEY, WINDOW, now.plusMillis(20));
    assertEquals(List.of(2L, 3L), List.of(second.count(), third.count()));
    assertEquals(
        List.of(first.resetAt(), first.resetAt()),
        List.of(second.resetAt(), third.resetAt()),
        "a fixed window ends when it ends: hits inside it must not push the reset out");
  }

  /**
   * Opens a fresh window once the previous one has lapsed.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: opens a fresh window once the previous one has lapsed"
          + " [contract:rate-limit-store/increment/opens-fresh-window-once-previous]")
  default void incrementOpensFreshWindowOncePrevious() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    RateLimitWindow first = store.increment(KEY, WINDOW, now);
    Instant after = first.resetAt().plusMillis(1);
    RateLimitWindow result = store.increment(KEY, WINDOW, after);
    assertEquals(1, result.count());
    assertEndsNear(after.plus(WINDOW), result.resetAt());
  }

  /**
   * Counts each key on its own.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: counts each key on its own"
          + " [contract:rate-limit-store/increment/counts-each-key-own]")
  default void incrementCountsEachKeyOwn() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    store.increment(KEY, WINDOW, now);
    store.increment(KEY, WINDOW, now);
    assertEquals(1, store.increment(OTHER_KEY, WINDOW, now).count());
  }

  /**
   * Gives every concurrent hit its own count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: gives every concurrent hit its own count"
          + " [contract:rate-limit-store/increment/gives-every-concurrent-hit-own]")
  default void incrementGivesEveryConcurrentHitOwn() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    List<Long> counts =
        AuthRequestFixtures.race(5, i -> store.increment(KEY, WINDOW, now).count()).stream()
            .sorted()
            .toList();
    assertEquals(
        List.of(1L, 2L, 3L, 4L, 5L),
        counts,
        "the limiter decides on the returned count: concurrent hits sharing a count are the"
            + " burst that slips past the threshold");
    assertEquals(6, store.increment(KEY, WINDOW, now).count(), "no hit may be lost");
  }

  /**
   * Sends the key back to a fresh window.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "reset: sends the key back to a fresh window"
          + " [contract:rate-limit-store/reset/sends-key-back-fresh-window]")
  default void resetSendsKeyBackFreshWindow() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    store.increment(KEY, WINDOW, now);
    store.increment(KEY, WINDOW, now);
    store.reset(KEY);
    RateLimitWindow result = store.increment(KEY, WINDOW, now);
    assertEquals(1, result.count());
    assertEndsNear(now.plus(WINDOW), result.resetAt());
  }

  /**
   * Clears only the key it is given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "reset: clears only the key it is given"
          + " [contract:rate-limit-store/reset/clears-only-key-given]")
  default void resetClearsOnlyKeyGiven() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    store.increment(KEY, WINDOW, now);
    store.increment(OTHER_KEY, WINDOW, now);
    store.reset(KEY);
    assertEquals(2, store.increment(OTHER_KEY, WINDOW, now).count());
  }

  /**
   * Is a no-op for a key with no counter.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "reset: is a no-op for a key with no counter"
          + " [contract:rate-limit-store/reset/no-op-key-no-counter]")
  default void resetNoOpKeyNoCounter() throws Exception {
    RateLimitStore store = newStore();
    Instant now = clock().instant();
    store.reset("never-seen");
    assertEquals(1, store.increment("never-seen", WINDOW, now).count());
  }
}
