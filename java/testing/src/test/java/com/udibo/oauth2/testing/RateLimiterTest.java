package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.DefaultRateLimiter;
import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.RateLimitResult;
import com.udibo.oauth2.identity.RateLimitWindow;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

class RateLimiterTest {
  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));

  @Test
  void allowsUpToTheLimitThenBlocksWithinTheWindow() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore())
            .limit(3)
            .window(Duration.ofSeconds(60))
            .clock(clock)
            .build();
    assertEquals(3, limiter.limit());
    assertEquals(Duration.ofSeconds(60), limiter.window());
    Instant end = clock.instant().plusSeconds(60);
    assertEquals(new RateLimitResult(true, 2, end, Duration.ZERO), limiter.check("k"));
    assertEquals(new RateLimitResult(true, 1, end, Duration.ZERO), limiter.check("k"));
    assertEquals(new RateLimitResult(true, 0, end, Duration.ZERO), limiter.check("k"));
    clock.advance(Duration.ofSeconds(20));
    assertEquals(new RateLimitResult(false, 0, end, Duration.ofSeconds(40)), limiter.check("k"));
  }

  @Test
  void startsAFreshWindowAfterItElapses() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore())
            .limit(1)
            .window(Duration.ofSeconds(10))
            .clock(clock)
            .build();
    assertTrue(limiter.check("k").allowed());
    assertFalse(limiter.check("k").allowed());
    clock.advance(Duration.ofSeconds(10));
    assertTrue(limiter.check("k").allowed());
  }

  @Test
  void tracksKeysIndependentlyAndResetClearsOne() throws Exception {
    DefaultRateLimiter limiter =
        DefaultRateLimiter.builder(new MemoryRateLimitStore()).limit(1).clock(clock).build();
    assertTrue(limiter.check("a").allowed());
    assertTrue(limiter.check("b").allowed());
    assertFalse(limiter.check("a").allowed());
    limiter.reset("a");
    assertTrue(limiter.check("a").allowed());
    assertFalse(limiter.check("b").allowed());
  }

  @Test
  void twoInstancesSharingAStoreAgreeOnTheLimit() throws Exception {
    MemoryRateLimitStore store = new MemoryRateLimitStore();
    DefaultRateLimiter one = DefaultRateLimiter.builder(store).limit(2).clock(clock).build();
    DefaultRateLimiter two = DefaultRateLimiter.builder(store).limit(2).clock(clock).build();
    assertTrue(one.check("k").allowed());
    assertTrue(two.check("k").allowed());
    assertFalse(one.check("k").allowed());
  }

  @Test
  void defaultsFollowTheSpec() {
    DefaultRateLimiter limiter = DefaultRateLimiter.builder(new MemoryRateLimitStore()).build();
    assertEquals(10, limiter.limit());
    assertEquals(Duration.ofMinutes(15), limiter.window());
    assertEquals("DefaultRateLimiter[limit=10, window=PT15M]", limiter.toString());
  }

  @Test
  void refusesBadOptions() {
    DefaultRateLimiter.Builder builder = DefaultRateLimiter.builder(new MemoryRateLimitStore());
    assertThrows(IllegalArgumentException.class, () -> builder.limit(0));
    assertThrows(IllegalArgumentException.class, () -> builder.window(Duration.ZERO));
    assertThrows(IllegalArgumentException.class, () -> builder.window(Duration.ofSeconds(-1)));
    assertThrows(IllegalArgumentException.class, () -> new MemoryRateLimitStore(0));
  }

  @Test
  void keepsTheStoreBoundedWhenUniqueKeysFloodIn() {
    MemoryRateLimitStore store = new MemoryRateLimitStore(100);
    Instant now = clock.instant();
    for (int i = 0; i < 250; i++) {
      store.increment("k" + i, Duration.ofMinutes(1), now);
      assertTrue(store.size() <= 100);
    }
  }

  @Test
  void sweepsLapsedWindowsAsWritesAccumulate() {
    MemoryRateLimitStore store = new MemoryRateLimitStore();
    Instant now = clock.instant();
    for (int i = 0; i < 500; i++) {
      store.increment("old" + i, Duration.ofSeconds(1), now);
    }
    Instant later = now.plusSeconds(5);
    for (int i = 0; i < 500; i++) {
      store.increment("new" + i, Duration.ofSeconds(60), later);
    }
    assertEquals(500, store.size());
  }

  @Test
  void reclaimsLapsedWindowsAtCapacityBeforeLiveOnes() {
    MemoryRateLimitStore store = new MemoryRateLimitStore(10);
    Instant now = clock.instant();
    for (int i = 0; i < 5; i++) {
      store.increment("live" + i, Duration.ofMinutes(10), now);
    }
    for (int i = 0; i < 5; i++) {
      store.increment("short" + i, Duration.ofSeconds(1), now);
    }
    store.increment("trigger", Duration.ofMinutes(10), now.plusSeconds(2));
    assertEquals(6, store.size());
    assertEquals(2, store.increment("live0", Duration.ofMinutes(10), now.plusSeconds(2)).count());
  }

  @Test
  void evictsTheColdestWindowFirstAndKeepsABlockingCounter() {
    MemoryRateLimitStore store = new MemoryRateLimitStore(10);
    Instant now = clock.instant();
    Duration window = Duration.ofMinutes(10);
    for (int i = 0; i < 5; i++) {
      store.increment("hot", window, now);
    }
    for (int i = 0; i < 100; i++) {
      store.increment("flood" + i, window, now);
    }
    RateLimitWindow hot = store.increment("hot", window, now);
    assertEquals(6, hot.count());
  }

  @Test
  void doesNotLoseCountsUnderConcurrentIncrements() throws Exception {
    MemoryRateLimitStore store = new MemoryRateLimitStore();
    Instant now = clock.instant();
    int callers = 16;
    CountDownLatch go = new CountDownLatch(1);
    List<Future<Long>> futures = new ArrayList<>();
    try (ExecutorService pool = Executors.newFixedThreadPool(callers)) {
      for (int i = 0; i < callers; i++) {
        Callable<Long> call =
            () -> {
              go.await();
              return store.increment("k", Duration.ofMinutes(1), now).count();
            };
        futures.add(pool.submit(call));
      }
      go.countDown();
      List<Long> counts = new ArrayList<>();
      for (Future<Long> future : futures) {
        counts.add(future.get());
      }
      assertEquals(callers, counts.stream().distinct().count());
    }
    assertEquals(callers + 1, store.increment("k", Duration.ofMinutes(1), now).count());
  }
}
