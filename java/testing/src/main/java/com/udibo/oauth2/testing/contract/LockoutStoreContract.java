package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.identity.LockoutRecord;
import com.udibo.oauth2.identity.LockoutStore;
import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code lockout-store} contract suite ({@code conformance/contracts/lockout-store.yaml}).
 * Implement it in a test class whose {@link #newStore()} returns a fresh, empty store.
 */
public interface LockoutStoreContract {
  /** The account most cases use. */
  String USER = "user-1";

  /** A second account, to check records stay apart. */
  String OTHER_USER = "user-2";

  /** The threshold the release cases pass. */
  int MAX_ATTEMPTS = 3;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  LockoutStore newStore() throws Exception;

  /**
   * The clock the cases read the current time from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private static int failures(@Nullable LockoutRecord record) {
    return record == null ? 0 : record.failures();
  }

  private static @Nullable Instant lockedUntil(@Nullable LockoutRecord record) {
    return record == null ? null : record.lockedUntil();
  }

  /**
   * Returns no record for an account with no record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "get: returns no record for an account with no record"
          + " [contract:lockout-store/get/returns-undefined-account-no-record]")
  default void getReturnsUndefinedAccountNoRecord() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    assertNull(store.get(USER, now));
  }

  /**
   * Records the first failure as one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: records the first failure as one"
          + " [contract:lockout-store/increment/records-first-failure]")
  default void incrementRecordsFirstFailure() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    LockoutRecord result = store.increment(USER, now);
    assertEquals(1, result.failures());
    assertNull(result.lockedUntil());
    assertEquals(1, failures(store.get(USER, now)));
  }

  /**
   * Adds one failure per call.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: adds one failure per call"
          + " [contract:lockout-store/increment/adds-failure-per-call]")
  default void incrementAddsFailurePerCall() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.increment(USER, now);
    assertEquals(3, store.increment(USER, now).failures());
  }

  /**
   * Counts each account on its own.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: counts each account on its own"
          + " [contract:lockout-store/increment/counts-each-account-own]")
  default void incrementCountsEachAccountOwn() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.increment(USER, now);
    assertEquals(1, store.increment(OTHER_USER, now).failures());
  }

  /**
   * Keeps an active lock while counting the failure.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: keeps an active lock while counting the failure"
          + " [contract:lockout-store/increment/keeps-active-lock-counting-failure]")
  default void incrementKeepsActiveLockCountingFailure() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    Instant lockedUntil = now.plusSeconds(60);
    store.set(USER, new LockoutRecord(10, lockedUntil));
    LockoutRecord result = store.increment(USER, now);
    assertEquals(11, result.failures());
    assertEquals(
        lockedUntil,
        result.lockedUntil(),
        "a failed attempt against a locked account must not extend or drop the lock");
  }

  /**
   * Starts a fresh count once the lock has expired.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: starts a fresh count once the lock has expired"
          + " [contract:lockout-store/increment/starts-fresh-count-once-lock]")
  default void incrementStartsFreshCountOnceLock() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.set(USER, new LockoutRecord(10, now.minusMillis(1)));
    LockoutRecord result = store.increment(USER, now);
    assertEquals(1, result.failures());
    assertNull(result.lockedUntil(), "an expired lock must be dropped, not carried on");
  }

  /**
   * Gives every concurrent failure its own count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: gives every concurrent failure its own count"
          + " [contract:lockout-store/increment/gives-every-concurrent-failure-own]")
  default void incrementGivesEveryConcurrentFailureOwn() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    List<LockoutRecord> results = AuthRequestFixtures.race(5, i -> store.increment(USER, now));
    assertEquals(
        List.of(1, 2, 3, 4, 5),
        results.stream().map(LockoutRecord::failures).sorted().toList(),
        "concurrent attempts sharing a count each get another guess past the threshold");
    assertEquals(5, failures(store.get(USER, now)));
  }

  /**
   * Gives every concurrent attempt against an active lock its own count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "increment: gives every concurrent attempt against an active lock its own count"
          + " [contract:lockout-store/increment/gives-every-concurrent-attempt-against]")
  default void incrementGivesEveryConcurrentAttemptAgainst() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    Instant lockedUntil = now.plusSeconds(60);
    store.set(USER, new LockoutRecord(3, lockedUntil));
    List<LockoutRecord> results = AuthRequestFixtures.race(4, i -> store.increment(USER, now));
    assertEquals(
        List.of(4, 5, 6, 7), results.stream().map(LockoutRecord::failures).sorted().toList());
    assertEquals(
        Collections.nCopies(4, lockedUntil),
        results.stream().map(LockoutRecord::lockedUntil).toList(),
        "every attempt counted during the lock must see it");
  }

  /**
   * Persists the record as given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "set: persists the record as given" + " [contract:lockout-store/set/persists-record-given]")
  default void setPersistsRecordGiven() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    Instant lockedUntil = now.plusSeconds(60);
    store.set(USER, new LockoutRecord(10, lockedUntil));
    LockoutRecord record = store.get(USER, now);
    assertEquals(10, failures(record));
    assertEquals(lockedUntil, lockedUntil(record));
  }

  /**
   * Replaces a record that was already there.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "set: replaces a record that was already there"
          + " [contract:lockout-store/set/replaces-record-was-already-there]")
  default void setReplacesRecordWasAlreadyThere() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.set(USER, LockoutRecord.unlocked(4));
    LockoutRecord record = store.get(USER, now);
    assertEquals(4, failures(record));
    assertNull(lockedUntil(record));
  }

  /**
   * Locks the account while its count stands, keeping the count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: locks the account while its count stands, keeping the count"
          + " [contract:lockout-store/lock/locks-account-count-stands-keeping]")
  default void lockLocksAccountCountStandsKeeping() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 3; i++) {
      store.increment(USER, now);
    }
    Instant lockedUntil = now.plusSeconds(60);
    assertEquals(lockedUntil, store.lock(USER, 3, lockedUntil, now));
    LockoutRecord record = store.get(USER, now);
    assertEquals(3, failures(record));
    assertEquals(lockedUntil, lockedUntil(record));
  }

  /**
   * Locks when later attempts counted past the lock's own count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: locks when later attempts counted past the lock's own count"
          + " [contract:lockout-store/lock/locks-later-attempts-counted-past]")
  default void lockLocksLaterAttemptsCountedPast() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 5; i++) {
      store.increment(USER, now);
    }
    assertEquals(now.plusSeconds(60), store.lock(USER, 3, now.plusSeconds(60), now));
    assertEquals(5, failures(store.get(USER, now)));
  }

  /**
   * Leaves an active lock's end alone and reports it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: leaves an active lock's end alone and reports it"
          + " [contract:lockout-store/lock/leaves-active-locks-end-alone]")
  default void lockLeavesActiveLocksEndAlone() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 4; i++) {
      store.increment(USER, now);
    }
    Instant lockedUntil = now.plusSeconds(60);
    store.lock(USER, 3, lockedUntil, now);
    Instant later = now.plusMillis(1);
    assertEquals(
        lockedUntil,
        store.lock(USER, 4, lockedUntil.plusMillis(1), later),
        "a later over-budget attempt must learn the end already in force");
    assertEquals(lockedUntil, lockedUntil(store.get(USER, later)));
  }

  /**
   * Gives concurrent locks one end.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: gives concurrent locks one end"
          + " [contract:lockout-store/lock/gives-concurrent-locks-end]")
  default void lockGivesConcurrentLocksEnd() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 6; i++) {
      store.increment(USER, now);
    }
    List<@Nullable Instant> ends =
        AuthRequestFixtures.race(
            4,
            offset ->
                store.lock(
                    USER,
                    3 + offset,
                    now.plusSeconds(60).plusMillis(offset),
                    now.plusMillis(offset)));
    Instant stored = lockedUntil(store.get(USER, now.plusMillis(3)));
    assertNotNull(stored);
    assertEquals(
        Collections.nCopies(4, stored),
        ends,
        "a read then a write lets one lock overwrite another");
  }

  /**
   * Replaces a lock that has expired.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: replaces a lock that has expired"
          + " [contract:lockout-store/lock/replaces-lock-has-expired]")
  default void lockReplacesLockHasExpired() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.set(USER, new LockoutRecord(3, now.minusMillis(1)));
    Instant lockedUntil = now.plusSeconds(60);
    assertEquals(lockedUntil, store.lock(USER, 3, lockedUntil, now));
    assertEquals(lockedUntil, lockedUntil(store.get(USER, now)));
  }

  /**
   * Refuses once the account was cleared.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: refuses once the account was cleared"
          + " [contract:lockout-store/lock/refuses-once-account-was-cleared]")
  default void lockRefusesOnceAccountWasCleared() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 3; i++) {
      store.increment(USER, now);
    }
    store.clear(USER);
    assertNull(
        store.lock(USER, 3, now.plusSeconds(60), now),
        "a lock computed before a successful sign-in must not land after it");
    assertNull(store.get(USER, now));
  }

  /**
   * Refuses once a fresh count started below the lock's count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: refuses once a fresh count started below the lock's count"
          + " [contract:lockout-store/lock/refuses-once-fresh-count-started]")
  default void lockRefusesOnceFreshCountStarted() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 3; i++) {
      store.increment(USER, now);
    }
    store.clear(USER);
    store.increment(USER, now);
    assertNull(store.lock(USER, 3, now.plusSeconds(60), now));
    LockoutRecord record = store.get(USER, now);
    assertEquals(1, failures(record));
    assertNull(lockedUntil(record));
  }

  /**
   * Locks only the account it is given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "lock: locks only the account it is given"
          + " [contract:lockout-store/lock/locks-only-account-given]")
  default void lockLocksOnlyAccountGiven() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 3; i++) {
      store.increment(USER, now);
    }
    store.increment(OTHER_USER, now);
    store.lock(USER, 3, now.plusSeconds(60), now);
    assertNull(lockedUntil(store.get(OTHER_USER, now)));
  }

  /**
   * Takes back one counted attempt.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: takes back one counted attempt"
          + " [contract:lockout-store/release/takes-back-counted-attempt]")
  default void releaseTakesBackCountedAttempt() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.increment(USER, now);
    store.release(USER, MAX_ATTEMPTS, now);
    assertEquals(1, failures(store.get(USER, now)));
    assertEquals(2, store.increment(USER, now).failures());
  }

  /**
   * Leaves no count behind for the last attempt.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: leaves no count behind for the last attempt"
          + " [contract:lockout-store/release/leaves-no-count-behind-last]")
  default void releaseLeavesNoCountBehindLast() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.release(USER, MAX_ATTEMPTS, now);
    assertEquals(0, failures(store.get(USER, now)));
    assertEquals(1, store.increment(USER, now).failures());
  }

  /**
   * Never takes the count below zero.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: never takes the count below zero"
          + " [contract:lockout-store/release/never-takes-count-below-zero]")
  default void releaseNeverTakesCountBelowZero() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.release(USER, MAX_ATTEMPTS, now);
    store.release(USER, MAX_ATTEMPTS, now);
    assertEquals(0, failures(store.get(USER, now)));
    assertEquals(1, store.increment(USER, now).failures());
  }

  /**
   * Drops the lock once the count falls below maxAttempts.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: drops the lock once the count falls below maxAttempts"
          + " [contract:lockout-store/release/drops-lock-once-count-falls]")
  default void releaseDropsLockOnceCountFalls() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.set(USER, new LockoutRecord(MAX_ATTEMPTS, now.plusSeconds(60)));
    store.release(USER, MAX_ATTEMPTS, now);
    LockoutRecord record = store.get(USER, now);
    assertEquals(MAX_ATTEMPTS - 1, failures(record));
    assertNull(lockedUntil(record), "a lock the counted attempts no longer reach must not stand");
  }

  /**
   * Keeps the lock while the count still reaches maxAttempts.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: keeps the lock while the count still reaches maxAttempts"
          + " [contract:lockout-store/release/keeps-lock-count-still-reaches]")
  default void releaseKeepsLockCountStillReaches() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    Instant lockedUntil = now.plusSeconds(60);
    store.set(USER, new LockoutRecord(MAX_ATTEMPTS + 1, lockedUntil));
    store.release(USER, MAX_ATTEMPTS, now);
    LockoutRecord record = store.get(USER, now);
    assertEquals(MAX_ATTEMPTS, failures(record));
    assertEquals(lockedUntil, lockedUntil(record));
  }

  /**
   * Takes back exactly one attempt per release among concurrent attempts.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: takes back exactly one attempt per release among concurrent attempts"
          + " [contract:lockout-store/release/takes-back-exactly-attempt-per]")
  default void releaseTakesBackExactlyAttemptPer() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 5; i++) {
      store.increment(USER, now);
    }
    AuthRequestFixtures.race(
        6,
        i -> {
          if (i < 3) {
            store.release(USER, 100, now);
          } else {
            store.increment(USER, now);
          }
          return null;
        });
    assertEquals(
        5,
        failures(store.get(USER, now)),
        "a read-modify-write lets a release overwrite a concurrent attempt's count");
  }

  /**
   * Takes back one attempt per concurrent release.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: takes back one attempt per concurrent release"
          + " [contract:lockout-store/release/takes-back-attempt-per-concurrent]")
  default void releaseTakesBackAttemptPerConcurrent() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    for (int i = 0; i < 5; i++) {
      store.increment(USER, now);
    }
    AuthRequestFixtures.race(
        3,
        i -> {
          store.release(USER, 100, now);
          return null;
        });
    assertEquals(
        2,
        failures(store.get(USER, now)),
        "a read-modify-write lets concurrent releases share one decrement");
  }

  /**
   * Leaves a record whose lock has expired as it is.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: leaves a record whose lock has expired as it is"
          + " [contract:lockout-store/release/leaves-record-whose-lock-has]")
  default void releaseLeavesRecordWhoseLockHas() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.set(USER, new LockoutRecord(MAX_ATTEMPTS, now.minusMillis(1)));
    store.release(USER, MAX_ATTEMPTS, now);
    assertEquals(
        1,
        store.increment(USER, now).failures(),
        "the expired lock's window is over, so the next attempt starts a fresh count");
  }

  /**
   * Releases only the account it is given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "release: releases only the account it is given"
          + " [contract:lockout-store/release/releases-only-account-given]")
  default void releaseReleasesOnlyAccountGiven() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.increment(OTHER_USER, now);
    store.release(USER, MAX_ATTEMPTS, now);
    assertEquals(1, failures(store.get(OTHER_USER, now)));
  }

  /**
   * Drops the account's failures and lock.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "clear: drops the account's failures and lock"
          + " [contract:lockout-store/clear/drops-accounts-failures-lock]")
  default void clearDropsAccountsFailuresLock() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.set(USER, new LockoutRecord(10, now.plusSeconds(60)));
    store.clear(USER);
    assertNull(store.get(USER, now));
    assertEquals(1, store.increment(USER, now).failures());
  }

  /**
   * Clears only the account it is given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "clear: clears only the account it is given"
          + " [contract:lockout-store/clear/clears-only-account-given]")
  default void clearClearsOnlyAccountGiven() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.increment(USER, now);
    store.increment(OTHER_USER, now);
    store.clear(USER);
    assertEquals(1, failures(store.get(OTHER_USER, now)));
  }

  /**
   * Is a no-op for an account with no record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "clear: is a no-op for an account with no record"
          + " [contract:lockout-store/clear/no-op-account-no-record]")
  default void clearNoOpAccountNoRecord() throws Exception {
    LockoutStore store = newStore();
    Instant now = clock().instant();
    store.clear(USER);
    assertNull(store.get(USER, now));
  }
}
