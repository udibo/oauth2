package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.DefaultAccountLockout;
import com.udibo.oauth2.identity.LockoutAttempt;
import com.udibo.oauth2.identity.LockoutRecord;
import com.udibo.oauth2.identity.LockoutStatus;
import com.udibo.oauth2.identity.LockoutStore;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class AccountLockoutTest {
  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Test
  void locksAfterTheThresholdAndUnlocksWhenItExpires() throws Exception {
    MemoryLockoutStore store = new MemoryLockoutStore();
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(store)
            .maxAttempts(3)
            .lockDuration(Duration.ofMinutes(1))
            .clock(clock)
            .build();
    assertEquals(3, lockout.maxAttempts());
    assertEquals(Duration.ofMinutes(1), lockout.lockDuration());
    assertEquals(new LockoutStatus(false, 0, null), lockout.status("u"));
    assertEquals(new LockoutAttempt(1, false, false, null), lockout.reserveAttempt("u"));
    assertEquals(new LockoutAttempt(2, false, false, null), lockout.reserveAttempt("u"));
    Instant end = clock.instant().plus(Duration.ofMinutes(1));
    assertEquals(new LockoutAttempt(3, true, true, end), lockout.reserveAttempt("u"));
    assertEquals(new LockoutAttempt(4, true, false, end), lockout.reserveAttempt("u"));
    assertEquals(new LockoutStatus(true, 4, end), lockout.status("u"));

    clock.advance(Duration.ofMinutes(1));
    assertEquals(new LockoutStatus(false, 4, null), lockout.status("u"));
    assertEquals(new LockoutAttempt(1, false, false, null), lockout.reserveAttempt("u"));
    assertTrue(lockout.releaseAttempt("u"));
    assertEquals(new LockoutStatus(false, 0, null), lockout.status("u"));

    lockout.reserveAttempt("u");
    lockout.reset("u");
    assertNull(store.get("u", clock.instant()));
  }

  @Test
  void aLockAtTheLargestDurationSaturatesInsteadOfOverflowing() throws Exception {
    Duration largest = Duration.ofSeconds(Long.MAX_VALUE, 999_999_999);
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(new MemoryLockoutStore(largest, Integer.MAX_VALUE, clock))
            .maxAttempts(1)
            .lockDuration(largest)
            .clock(clock)
            .build();
    assertEquals(new LockoutAttempt(1, true, true, Instant.MAX), lockout.reserveAttempt("u"));
    clock.advance(Duration.ofDays(3650));
    assertEquals(new LockoutStatus(true, 1, Instant.MAX), lockout.status("u"));
  }

  @Test
  void usesTheSpecDefaults() {
    DefaultAccountLockout lockout = DefaultAccountLockout.builder(new MemoryLockoutStore()).build();
    assertEquals(10, lockout.maxAttempts());
    assertEquals(Duration.ofMinutes(15), lockout.lockDuration());
    assertEquals("DefaultAccountLockout[maxAttempts=10, lockDuration=PT15M]", lockout.toString());
    assertThrows(NullPointerException.class, () -> DefaultAccountLockout.builder(null));
    DefaultAccountLockout.Builder builder = DefaultAccountLockout.builder(new MemoryLockoutStore());
    assertThrows(IllegalArgumentException.class, () -> builder.maxAttempts(0));
    assertThrows(IllegalArgumentException.class, () -> builder.lockDuration(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class, () -> builder.lockDuration(Duration.ofSeconds(-1)));
    assertThrows(NullPointerException.class, () -> builder.clock(null));
  }

  /** A store whose lock is refused once (a sign-in cleared the count) counts the attempt again. */
  @Test
  void countsAgainWhenTheLockIsRefused() throws Exception {
    MemoryLockoutStore memory = new MemoryLockoutStore();
    AtomicBoolean refuseNext = new AtomicBoolean(true);
    LockoutStore store =
        new ForwardingStore(memory) {
          @Override
          public @Nullable Instant lock(
              String userId, int failures, Instant lockedUntil, Instant now) {
            if (refuseNext.getAndSet(false)) {
              memory.clear(userId);
              return null;
            }
            return memory.lock(userId, failures, lockedUntil, now);
          }
        };
    DefaultAccountLockout lockout =
        DefaultAccountLockout.builder(store).maxAttempts(1).clock(clock).build();
    LockoutAttempt attempt = lockout.reserveAttempt("u");
    assertTrue(attempt.locked());
    assertTrue(attempt.justLocked());
    assertNotNull(attempt.lockedUntil());

    // Refused twice in a row: the attempt stays counted and unlocked.
    LockoutStore never =
        new ForwardingStore(memory) {
          @Override
          public @Nullable Instant lock(
              String userId, int failures, Instant lockedUntil, Instant now) {
            return null;
          }
        };
    LockoutAttempt unlocked =
        DefaultAccountLockout.builder(never)
            .maxAttempts(1)
            .clock(clock)
            .build()
            .reserveAttempt("v");
    assertFalse(unlocked.locked());
    assertEquals(2, unlocked.failures());
  }

  @Test
  void expiresIdleRecordsAndRefusesBadLimits() throws Exception {
    MemoryLockoutStore store = new MemoryLockoutStore(Duration.ofMinutes(5), 100, clock);
    Instant now = clock.instant();
    store.increment("u", now);
    assertEquals(1, store.size());
    assertNull(store.get("u", now.plus(Duration.ofMinutes(5))));
    assertEquals(0, store.size());
    // A locked record never expires while its lock stands.
    store.set("locked", new LockoutRecord(3, now.plus(Duration.ofHours(1))));
    assertNotNull(store.get("locked", now.plus(Duration.ofMinutes(30))));
    // An expired record counts as no record for every operation.
    store.increment("idle", now);
    Instant later = now.plus(Duration.ofMinutes(6));
    assertNull(store.lock("idle", 1, later.plusSeconds(60), later));
    store.release("idle", 3, later);
    assertEquals(1, store.increment("idle", later).failures());
    assertThrows(
        IllegalArgumentException.class, () -> new MemoryLockoutStore(Duration.ZERO, 1, clock));
    assertThrows(
        IllegalArgumentException.class,
        () -> new MemoryLockoutStore(Duration.ofSeconds(-1), 1, clock));
    assertThrows(
        IllegalArgumentException.class,
        () -> new MemoryLockoutStore(Duration.ofHours(1), 0, clock));
    assertThrows(
        NullPointerException.class, () -> new MemoryLockoutStore(Duration.ofHours(1), 1, null));
  }

  @Test
  void evictsUnlockedLowCountsFirstAndNeverTheRecordJustWritten() throws Exception {
    MemoryLockoutStore store = new MemoryLockoutStore(Duration.ofHours(1), 3, clock);
    Instant now = clock.instant();
    store.set("locked-late", new LockoutRecord(5, now.plusSeconds(600)));
    store.set("locked-early", new LockoutRecord(5, now.plusSeconds(300)));
    store.increment("two", now);
    store.increment("two", now);
    store.increment("one", now.plusSeconds(1));
    // "one" was just written, so the unlocked "two" goes even with more failures.
    assertEquals(3, store.size());
    assertNull(store.get("two", now));
    assertNotNull(store.get("one", now));
    store.increment("fresh", now.plusSeconds(2));
    // Unlocked records go before locked ones.
    assertNull(store.get("one", now));
    store.set("newest", new LockoutRecord(9, now.plusSeconds(900)));
    // "fresh" is the only unlocked one left.
    assertNull(store.get("fresh", now));
    store.set("newer", new LockoutRecord(9, now.plusSeconds(950)));
    // Among locks, the earliest end goes.
    assertNull(store.get("locked-early", now));
    assertNotNull(store.get("locked-late", now));

    MemoryLockoutStore ties = new MemoryLockoutStore(Duration.ofHours(1), 2, clock);
    ties.increment("a", now);
    ties.increment("b", now.plusSeconds(1));
    ties.increment("c", now.plusSeconds(2));
    // Same failures: the oldest touch goes.
    assertNull(ties.get("a", now.plusSeconds(2)));
    MemoryLockoutStore fewer = new MemoryLockoutStore(Duration.ofHours(1), 2, clock);
    fewer.increment("a", now);
    fewer.increment("a", now);
    fewer.increment("b", now.plusSeconds(1));
    fewer.increment("c", now.plusSeconds(2));
    // Fewer failures go first, even when touched later.
    assertNull(fewer.get("b", now.plusSeconds(2)));
    assertNotNull(fewer.get("a", now.plusSeconds(2)));

    MemoryLockoutStore single = new MemoryLockoutStore(Duration.ofHours(1), 1, clock);
    single.increment("a", now);
    single.increment("b", now);
    assertEquals(1, single.size());
    assertNotNull(single.get("b", now));
  }

  @Test
  void sweepsExpiredRecordsEveryThousandWrites() {
    MemoryLockoutStore store = new MemoryLockoutStore(Duration.ofMinutes(1), 100_000, clock);
    Instant now = clock.instant();
    store.increment("old", now);
    Instant later = now.plus(Duration.ofMinutes(2));
    for (int i = 0; i < 998; i++) {
      store.increment("u" + i, later);
    }
    assertEquals(999, store.size());
    store.increment("last", later);
    assertEquals(999, store.size());
  }

  private static class ForwardingStore implements LockoutStore {
    private final MemoryLockoutStore delegate;

    ForwardingStore(MemoryLockoutStore delegate) {
      this.delegate = delegate;
    }

    @Override
    public @Nullable LockoutRecord get(String userId, Instant now) {
      return delegate.get(userId, now);
    }

    @Override
    public LockoutRecord increment(String userId, Instant now) {
      return delegate.increment(userId, now);
    }

    @Override
    public void set(String userId, LockoutRecord record) {
      delegate.set(userId, record);
    }

    @Override
    public @Nullable Instant lock(String userId, int failures, Instant lockedUntil, Instant now) {
      return delegate.lock(userId, failures, lockedUntil, now);
    }

    @Override
    public void release(String userId, int maxAttempts, Instant now) {
      delegate.release(userId, maxAttempts, now);
    }

    @Override
    public void clear(String userId) {
      delegate.clear(userId);
    }
  }
}
