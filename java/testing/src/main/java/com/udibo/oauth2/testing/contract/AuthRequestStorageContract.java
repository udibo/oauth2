package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.AuthRequestStorage;
import com.udibo.oauth2.Presence;
import com.udibo.oauth2.Secret;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code auth-request-storage} contract suite ({@code
 * conformance/contracts/auth-request-storage.yaml}). Implement it in a test class and return a
 * fresh, empty store from {@link #newStorage()}.
 *
 * <p>The load-bearing case races {@value #CONCURRENT_CALLERS} callers taking one {@code state}:
 * only an atomic read-and-remove hands the record to exactly one of them. A race is probabilistic,
 * so a lucky interleaving can still pass a single run.
 *
 * <p>Override the defaults to describe the store:
 *
 * <ul>
 *   <li>{@link #atomicTake()} returns {@code false} for a store whose take cannot be atomic; the
 *       race cases are then skipped.
 *   <li>{@link #clearScope()} returns {@link ClearScope#SCOPED} for a store shared between users
 *       whose {@code clear()} removes only expired records.
 *   <li>{@link #independentHandles()} returns {@code true}, with {@link #openHandle()}, for a
 *       durable store several processes share.
 *   <li>{@link #closeHandle(AuthRequestStorage)} releases a handle's connection.
 *   <li>{@link #clock()} returns the store's own clock so fixtures agree with it.
 * </ul>
 */
public interface AuthRequestStorageContract {
  /** How many callers the race cases run at once. */
  int CONCURRENT_CALLERS = 8;

  /** What a store's {@link AuthRequestStorage#clear()} removes. */
  enum ClearScope {
    /** Every record, as a store private to one browser or session does. */
    ALL,
    /** Only expired records, as a store shared between users does. */
    SCOPED
  }

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when the store cannot be built
   */
  AuthRequestStorage newStorage() throws Exception;

  /**
   * Whether {@link AuthRequestStorage#take(String)} is atomic. {@code true} by default, so a store
   * that meant to be atomic and is not fails loudly.
   *
   * @return whether take is atomic
   */
  default boolean atomicTake() {
    return true;
  }

  /**
   * What the store's {@code clear()} removes. {@link ClearScope#ALL} by default.
   *
   * @return the clear scope
   */
  default ClearScope clearScope() {
    return ClearScope.ALL;
  }

  /**
   * Whether {@link #openHandle()} opens independent handles onto the store {@link #newStorage()}
   * set up. {@code false} by default.
   *
   * @return whether the independent-handle cases run
   */
  default boolean independentHandles() {
    return false;
  }

  /**
   * Opens a new handle, with its own connection, onto the backing store this test's {@link
   * #newStorage()} set up, as a fresh worker would.
   *
   * @return the handle
   * @throws Exception when the handle cannot be opened
   */
  default AuthRequestStorage openHandle() throws Exception {
    throw new UnsupportedOperationException("openHandle is not implemented");
  }

  /**
   * Closes a store the suite is done with, even when the test fails. Does nothing by default.
   *
   * @param storage the store or handle
   * @throws Exception when closing fails
   */
  default void closeHandle(AuthRequestStorage storage) throws Exception {}

  /**
   * The clock the suite builds fixture times from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * Returns {@code null} for an unknown state.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns null for an unknown state"
          + " [contract:auth-request-storage/set-get-delete/returns-null-unknown-state]")
  default void getReturnsNullForUnknownState() throws Exception {
    withStorage(store -> assertNull(store.get("no-such-state")));
  }

  /**
   * Round-trips every field.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Round-trips every field of a stored record"
          + " [contract:auth-request-storage/set-get-delete/round-trips-every-field-stored]")
  default void roundTripsEveryField() throws Exception {
    withStorage(store -> {
      AuthRequestRecord stored = AuthRequestFixtures.record(clock());
      store.set("state-1", stored);
      AuthRequestFixtures.assertSameRecord(stored, store.get("state-1"), "the stored record");
    });
  }

  /**
   * Keeps a recorded null max age.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns a recorded maxAge of null as null, not as an absent field"
          + " [contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null]")
  default void keepsRecordedNullMaxAge() throws Exception {
    withStorage(store -> {
      AuthRequestRecord base = AuthRequestFixtures.record(clock());
      AuthRequestRecord stored =
          new AuthRequestRecord(
              base.codeVerifier(),
              base.returnTo(),
              base.scope(),
              Presence.ofNull(),
              false,
              base.replacesSession(),
              base.createdAt());
      store.set("state-1", stored);
      AuthRequestFixtures.assertSameRecord(
          stored,
          store.get("state-1"),
          "null records a sign-in that carried no max_age; an absent field makes the callback"
              + " fall back to its own pinned max_age");
    });
  }

  /**
   * Keeps records under different states apart.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps records under different states independent"
          + " [contract:auth-request-storage/set-get-delete/keeps-records-under-different-states]")
  default void keepsStatesIndependent() throws Exception {
    withStorage(store -> {
      store.set("state-1", AuthRequestFixtures.record(clock(), "verifier-1"));
      store.set("state-2", AuthRequestFixtures.record(clock(), "verifier-2"));
      assertEquals("verifier-1", AuthRequestFixtures.verifier(store.get("state-1")));
      assertEquals("verifier-2", AuthRequestFixtures.verifier(store.get("state-2")));
    });
  }

  /**
   * Deletes one record and leaves the others.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Deletes one record and leaves the others"
          + " [contract:auth-request-storage/set-get-delete/deletes-record-leaves-others]")
  default void deletesOneRecord() throws Exception {
    withStorage(store -> {
      store.set("state-1", AuthRequestFixtures.record(clock()));
      store.set("state-2", AuthRequestFixtures.record(clock()));
      store.delete("state-1");
      assertNull(store.get("state-1"));
      assertNotNull(store.get("state-2"), "delete must remove only the named state");
    });
  }

  /**
   * Clears every record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Clears every record [contract:auth-request-storage/set-get-delete/clears-every-record]")
  default void clearsEveryRecord() throws Exception {
    assumeTrue(clearScope() == ClearScope.ALL, "the store's clear() is scoped");
    withStorage(store -> {
      store.set("state-1", AuthRequestFixtures.record(clock()));
      store.set("state-2", AuthRequestFixtures.record(clock()));
      store.clear();
      assertNull(store.get("state-1"));
      assertNull(store.get("state-2"));
    });
  }

  /**
   * A scoped clear leaves every in-progress record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Leaves every in-progress record in place (clear scoped)"
          + " [contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place]")
  default void scopedClearLeavesLiveRecords() throws Exception {
    assumeTrue(clearScope() == ClearScope.SCOPED, "the store's clear() removes every record");
    withStorage(store -> {
      AuthRequestRecord first = AuthRequestFixtures.record(clock(), "verifier-1");
      AuthRequestRecord second = AuthRequestFixtures.record(clock(), "verifier-2");
      store.set("state-1", first);
      store.set("state-2", second);
      store.clear();
      String message =
          "clear() on a shared store must not cancel another user's sign-in that is still in"
              + " progress";
      AuthRequestFixtures.assertSameRecord(second, store.get("state-2"), message);
      AuthRequestFixtures.assertSameRecord(first, store.take("state-1"), message);
    });
  }

  /**
   * A scoped clear removes an expired record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Removes a record past any lifetime (clear scoped)"
          + " [contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime]")
  default void scopedClearRemovesExpiredRecord() throws Exception {
    assumeTrue(clearScope() == ClearScope.SCOPED, "the store's clear() removes every record");
    withStorage(store -> {
      store.set("expired", AuthRequestRecord.of(Secret.of("verifier-1"), Instant.EPOCH));
      store.clear();
      assertNull(store.get("expired"), "a scoped clear() must still remove expired records");
    });
  }

  /**
   * Take is implemented.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("Is implemented [contract:auth-request-storage/take/implemented]")
  default void takeIsImplemented() throws Exception {
    withStorage(store -> {
      try {
        store.take("no-such-state");
      } catch (UnsupportedOperationException e) {
        fail(
            "take is required: the client claims each record with it. Implement it atomically,"
                + " or return false from atomicTake() to record that it cannot be.",
            e);
      }
    });
  }

  /**
   * Take returns the record and removes it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns the record and removes it"
          + " [contract:auth-request-storage/take/returns-record-removes]")
  default void takeReturnsAndRemoves() throws Exception {
    withStorage(store -> {
      AuthRequestRecord stored = AuthRequestFixtures.record(clock());
      store.set("state-1", stored);
      AuthRequestFixtures.assertSameRecord(stored, store.take("state-1"), "the taken record");
      assertNull(store.get("state-1"), "a taken record must not be readable again");
      assertNull(store.take("state-1"));
    });
  }

  /**
   * Take returns {@code null} for an unknown state.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns null for an unknown state"
          + " [contract:auth-request-storage/take/returns-null-unknown-state]")
  default void takeReturnsNullForUnknownState() throws Exception {
    withStorage(store -> assertNull(store.take("no-such-state")));
  }

  /**
   * Concurrent takes of one state hand it to exactly one caller.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Hands one record to exactly one of 8 concurrent takes"
          + " [contract:auth-request-storage/take/hands-record-exactly-n-concurrent]")
  default void handsRecordToExactlyOneTaker() throws Exception {
    assumeTrue(atomicTake(), "the store's take is not atomic");
    withStorage(store -> {
      AuthRequestRecord stored = AuthRequestFixtures.record(clock());
      store.set("state-1", stored);
      List<AuthRequestRecord> winners =
          AuthRequestFixtures.winners(
              AuthRequestFixtures.<@Nullable AuthRequestRecord>race(
                  CONCURRENT_CALLERS, i -> store.take("state-1")));
      assertEquals(
          1,
          winners.size(),
          "a state is single-use: callbacks racing on it must not each receive the PKCE"
              + " verifier");
      AuthRequestFixtures.assertSameRecord(stored, winners.get(0), "the winning take");
      assertNull(store.get("state-1"));
    });
  }

  /**
   * Concurrent takes of two states each get their own record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Hands each record to its own taker when two states are taken concurrently"
          + " [contract:auth-request-storage/take/hands-each-record-own-taker]")
  default void handsEachRecordToItsOwnTaker() throws Exception {
    assumeTrue(atomicTake(), "the store's take is not atomic");
    withStorage(store -> {
      store.set("state-1", AuthRequestFixtures.record(clock(), "verifier-1"));
      store.set("state-2", AuthRequestFixtures.record(clock(), "verifier-2"));
      List<@Nullable AuthRequestRecord> taken =
          AuthRequestFixtures.<@Nullable AuthRequestRecord>race(
              2, i -> store.take("state-" + (i + 1)));
      assertEquals("verifier-1", AuthRequestFixtures.verifier(taken.get(0)));
      assertEquals("verifier-2", AuthRequestFixtures.verifier(taken.get(1)));
    });
  }

  /** Documents what a store without an atomic take leaves unchecked; always skipped. */
  @Test
  @Disabled("Documents stores whose take is not atomic (atomicTake() false)")
  @DisplayName(
      "Take is not atomic: two callbacks racing on one state can both redeem it (atomicTake"
          + " false) [contract:auth-request-storage/take-not-implemented-two-callbacks]")
  default void takeNotAtomic() {}

  /**
   * A record outlives the handle that wrote it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps a record written through one handle after that handle closes"
          + " [contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes]")
  default void keepsRecordAfterWriterCloses() throws Exception {
    assumeTrue(independentHandles(), "the store has no independent handles");
    withStorage(store -> {
      AuthRequestRecord stored = AuthRequestFixtures.record(clock());
      withHandle(writer -> writer.set("state-1", stored));
      withHandle(reader ->
          AuthRequestFixtures.assertSameRecord(
              stored,
              reader.get("state-1"),
              "a record must outlive the worker connection that wrote it"));
    });
  }

  /**
   * Independent handles taking one state hand it to exactly one of them.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Hands a record to exactly one of 8 independent handles taking it at once"
          + " [contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles]")
  default void handsRecordToExactlyOneHandle() throws Exception {
    assumeTrue(independentHandles(), "the store has no independent handles");
    assumeTrue(atomicTake(), "the store's take is not atomic");
    withStorage(store -> {
      AuthRequestRecord stored = AuthRequestFixtures.record(clock());
      withHandle(writer -> writer.set("state-1", stored));
      List<AuthRequestStorage> handles = new ArrayList<>();
      try {
        while (handles.size() < CONCURRENT_CALLERS) {
          handles.add(openHandle());
        }
        List<AuthRequestRecord> winners =
            AuthRequestFixtures.winners(
                AuthRequestFixtures.<@Nullable AuthRequestRecord>race(
                    CONCURRENT_CALLERS, i -> handles.get(i).take("state-1")));
        assertEquals(
            1,
            winners.size(),
            "workers with their own connections taking one state at once must not each receive"
                + " the PKCE verifier");
        AuthRequestFixtures.assertSameRecord(stored, winners.get(0), "the winning take");
      } finally {
        for (AuthRequestStorage handle : handles) {
          closeHandle(handle);
        }
      }
      withHandle(fresh ->
          assertNull(fresh.get("state-1"), "a taken record must be gone for every handle"));
    });
  }

  /** Documents what a store without independent handles leaves unchecked; always skipped. */
  @Test
  @Disabled("Documents stores without independent handles (independentHandles() false)")
  @DisplayName(
      "Not run across independent handles: a record's survival and single redemption across"
          + " workers is not covered (no openHandle)"
          + " [contract:auth-request-storage/independent-handles-not-covered]")
  default void independentHandlesNotCovered() {}

  private void withStorage(StorageBody<AuthRequestStorage> body) throws Exception {
    AuthRequestStorage store = newStorage();
    try {
      body.run(store);
    } finally {
      closeHandle(store);
    }
  }

  private void withHandle(StorageBody<AuthRequestStorage> body) throws Exception {
    AuthRequestStorage handle = openHandle();
    try {
      body.run(handle);
    } finally {
      closeHandle(handle);
    }
  }
}
