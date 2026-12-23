package com.udibo.oauth2.testing;

import com.udibo.oauth2.identity.PasskeyChallenge;
import com.udibo.oauth2.identity.PasskeyChallengeStore;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A {@link PasskeyChallengeStore} in one process's memory, for tests and local development. Expired
 * entries are dropped as new ones arrive. Every operation holds one lock, so {@link #take} is
 * atomic.
 */
public final class MemoryPasskeyChallengeStore implements PasskeyChallengeStore {
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, PasskeyChallenge> challenges = new LinkedHashMap<>();
  private final Clock clock;

  /** An empty store on the system clock. */
  public MemoryPasskeyChallengeStore() {
    this(Clock.systemUTC());
  }

  /**
   * An empty store.
   *
   * @param clock the clock that decides when stored challenges expire
   */
  public MemoryPasskeyChallengeStore(Clock clock) {
    this.clock = Objects.requireNonNull(clock, "clock");
  }

  @Override
  public void put(String ceremonyId, PasskeyChallenge challenge) {
    Instant now = clock.instant();
    lock.lock();
    try {
      challenges.values().removeIf(stored -> !stored.expiresAt().isAfter(now));
      challenges.put(ceremonyId, challenge);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<PasskeyChallenge> take(String ceremonyId) {
    lock.lock();
    try {
      return Optional.ofNullable(challenges.remove(ceremonyId));
    } finally {
      lock.unlock();
    }
  }
}
