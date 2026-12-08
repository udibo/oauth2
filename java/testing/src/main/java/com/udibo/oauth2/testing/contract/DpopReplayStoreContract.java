package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.DpopReplayStore;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code dpop-replay-store} contract suite ({@code
 * conformance/contracts/dpop-replay-store.yaml}). Implement it in a test class whose {@link
 * #newStore()} returns a fresh, empty store.
 */
public interface DpopReplayStoreContract {
  /** Concurrent spenders in the race case. */
  int CONCURRENT_SPENDERS = 16;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  DpopReplayStore newStore() throws Exception;

  /**
   * The clock the store reads, which the suite uses to make expiry times. The system clock by
   * default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private Instant later() {
    return clock().instant().plusSeconds(60);
  }

  /**
   * Spends a key once.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("Spends a key once [contract:dpop-replay-store/spends-key-once]")
  default void spendsKeyOnce() throws Exception {
    DpopReplayStore store = newStore();
    assertTrue(store.spend("jkt:jti-1", later()));
    assertFalse(store.spend("jkt:jti-1", later()));
  }

  /**
   * Spends distinct keys independently.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Spends distinct keys independently"
          + " [contract:dpop-replay-store/spends-distinct-keys-independently]")
  default void spendsDistinctKeysIndependently() throws Exception {
    DpopReplayStore store = newStore();
    assertTrue(store.spend("jkt:jti-1", later()));
    assertTrue(store.spend("jkt:jti-2", later()));
    assertTrue(store.spend("other:jti-1", later()));
  }

  /**
   * Lets exactly one of concurrent spends of one key succeed.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Lets exactly one of concurrent spends of one key succeed"
          + " [contract:dpop-replay-store/lets-exactly-concurrent-spends-key]")
  default void letsExactlyConcurrentSpendsKey() throws Exception {
    DpopReplayStore store = newStore();
    Instant expiresAt = later();
    List<Boolean> results =
        AuthRequestFixtures.race(CONCURRENT_SPENDERS, i -> store.spend("jkt:race", expiresAt));
    assertEquals(1, results.stream().filter(Boolean::booleanValue).count());
  }

  /**
   * Spends a key again once its record has expired.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Spends a key again once its record has expired"
          + " [contract:dpop-replay-store/spends-key-again-once-record]")
  default void spendsKeyAgainOnceRecord() throws Exception {
    DpopReplayStore store = newStore();
    assertTrue(store.spend("jkt:expired", clock().instant().minusSeconds(1)));
    assertTrue(store.spend("jkt:expired", later()));
  }
}
