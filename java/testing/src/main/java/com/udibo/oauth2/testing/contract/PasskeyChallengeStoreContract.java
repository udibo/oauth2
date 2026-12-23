package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.PasskeyCeremonyKind;
import com.udibo.oauth2.identity.PasskeyChallenge;
import com.udibo.oauth2.identity.PasskeyChallengeStore;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code passkey-challenge-store} contract suite ({@code
 * conformance/contracts/passkey-challenge-store.yaml}). Implement it in a test class whose {@link
 * #newStore()} returns a fresh, empty store. {@code take} must be atomic: it is what makes each
 * challenge single-use.
 */
public interface PasskeyChallengeStoreContract {
  /** Callers in the take race. */
  int CONCURRENT_CALLERS = 8;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  PasskeyChallengeStore newStore() throws Exception;

  /**
   * The clock the fixture times are built from. Pass the store's own clock so fixtures agree with
   * it. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private PasskeyChallenge challenge() {
    return new PasskeyChallenge(
        "c2lnbi1tZQ",
        PasskeyCeremonyKind.AUTHENTICATION,
        "login.example.com",
        "user-1",
        clock().instant().plus(Duration.ofMinutes(1)));
  }

  /**
   * Returns a stored challenge once.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns a stored challenge once"
          + " [contract:passkey-challenge-store/returns-stored-challenge-once]")
  default void returnsStoredChallengeOnce() throws Exception {
    PasskeyChallengeStore store = newStore();
    PasskeyChallenge challenge = challenge();
    store.put("ceremony-1", challenge);
    assertEquals(Optional.of(challenge), store.take("ceremony-1"));
    assertTrue(store.take("ceremony-1").isEmpty());
  }

  /**
   * Returns nothing for an unknown ceremony.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns undefined for an unknown ceremony"
          + " [contract:passkey-challenge-store/returns-undefined-unknown-ceremony]")
  default void returnsUndefinedUnknownCeremony() throws Exception {
    assertTrue(newStore().take("missing").isEmpty());
  }

  /**
   * Hands a challenge to exactly one of several concurrent takers.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Hands a challenge to exactly one of several concurrent takers"
          + " [contract:passkey-challenge-store/hands-challenge-exactly-several-concurrent]")
  default void handsChallengeExactlySeveralConcurrent() throws Exception {
    PasskeyChallengeStore store = newStore();
    store.put("ceremony-1", challenge());
    List<Optional<PasskeyChallenge>> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, caller -> store.take("ceremony-1"));
    assertEquals(
        1,
        results.stream().filter(Optional::isPresent).count(),
        "a challenge is single-use: concurrent takers must not each receive it");
  }
}
