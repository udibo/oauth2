package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class DiscoveryCacheTest {
  private static final String ISSUER = "https://as.example";

  private static final class MutableClock extends Clock {
    private volatile Instant now = Instant.parse("2026-01-01T00:00:00Z");

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }

    void advance(Duration by) {
      now = now.plus(by);
    }
  }

  private final MutableClock clock = new MutableClock();
  private final MemoryDiscoveryCache cache = MemoryDiscoveryCache.builder().clock(clock).build();
  private final AtomicInteger loads = new AtomicInteger();

  private DiscoveryCache.Loader counting(String metadata) {
    return () -> {
      loads.incrementAndGet();
      return metadata;
    };
  }

  /** Waits until a thread blocks, which for a follower means it has joined the shared load. */
  private static void awaitBlocked(Thread thread) throws InterruptedException {
    long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
    while (thread.getState() != Thread.State.WAITING && System.nanoTime() < until) {
      Thread.sleep(5);
    }
    assertEquals(Thread.State.WAITING, thread.getState());
  }

  @Test
  void servesFreshEntryWithoutLoading() throws Exception {
    DiscoveryEntry first = cache.resolve(ISSUER, counting("{\"a\":1}"));
    DiscoveryEntry second = cache.resolve(ISSUER + "/", counting("{\"b\":2}"));
    assertEquals("{\"a\":1}", second.metadata());
    assertEquals(first, second);
    assertEquals(clock.instant().plus(MemoryDiscoveryCache.DEFAULT_TTL), first.expiresAt());
    assertEquals(1, loads.get());
  }

  @Test
  void doesNotKeepFailedLoad() throws Exception {
    IllegalStateException failure = new IllegalStateException("down");
    assertSame(
        failure,
        assertThrows(
            IllegalStateException.class,
            () ->
                cache.resolve(
                    ISSUER,
                    () -> {
                      throw failure;
                    })));
    assertEquals("{}", cache.resolve(ISSUER, counting("{}")).metadata());
    assertEquals(1, loads.get());
  }

  @Test
  void givesOverlappingCallerLoadsMetadata() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CompletableFuture<DiscoveryEntry> first = new CompletableFuture<>();
    Thread leader =
        Thread.ofPlatform()
            .start(() -> {
              try {
                first.complete(
                    cache.resolve(
                        ISSUER,
                        () -> {
                          loads.incrementAndGet();
                          release.await();
                          return "{\"shared\":true}";
                        }));
              } catch (Exception e) {
                first.completeExceptionally(e);
              }
            });
    awaitBlocked(leader);
    CompletableFuture<DiscoveryEntry> second = new CompletableFuture<>();
    Thread follower =
        Thread.ofPlatform()
            .start(() -> {
              try {
                second.complete(cache.resolve(ISSUER, counting("{\"own\":true}")));
              } catch (Exception e) {
                second.completeExceptionally(e);
              }
            });
    awaitBlocked(follower);
    release.countDown();
    assertEquals("{\"shared\":true}", first.get(5, TimeUnit.SECONDS).metadata());
    assertEquals("{\"shared\":true}", second.get(5, TimeUnit.SECONDS).metadata());
    assertEquals(1, loads.get());
  }

  @Test
  void givesOverlappingCallerFailedLoadsError() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    IllegalStateException failure = new IllegalStateException("down");
    AtomicReference<Throwable> first = new AtomicReference<>();
    AtomicReference<Throwable> second = new AtomicReference<>();
    Thread leader =
        Thread.ofPlatform()
            .start(() -> {
              try {
                cache.resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      release.await();
                      throw failure;
                    });
              } catch (Exception e) {
                first.set(e);
              }
            });
    awaitBlocked(leader);
    Thread follower =
        Thread.ofPlatform()
            .start(() -> {
              try {
                cache.resolve(ISSUER, counting("{}"));
              } catch (Exception e) {
                second.set(e);
              }
            });
    awaitBlocked(follower);
    release.countDown();
    leader.join(5000);
    follower.join(5000);
    assertSame(failure, first.get());
    assertSame(failure, second.get());
    assertEquals(1, loads.get());
    assertEquals("{}", cache.resolve(ISSUER, counting("{}")).metadata());
    assertEquals(2, loads.get());
  }

  @Test
  void cancellingFollowerPreservesLoad() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    CompletableFuture<DiscoveryEntry> first = new CompletableFuture<>();
    Thread leader =
        Thread.ofPlatform()
            .start(() -> {
              try {
                first.complete(
                    cache.resolve(
                        ISSUER,
                        () -> {
                          loads.incrementAndGet();
                          release.await();
                          return "{\"kept\":true}";
                        }));
              } catch (Exception e) {
                first.completeExceptionally(e);
              }
            });
    awaitBlocked(leader);
    AtomicReference<Throwable> cancelled = new AtomicReference<>();
    Thread follower =
        Thread.ofPlatform()
            .start(() -> {
              try {
                cache.resolve(ISSUER, counting("{}"));
              } catch (Exception e) {
                cancelled.set(e);
              }
            });
    awaitBlocked(follower);
    follower.interrupt();
    follower.join(5000);
    assertInstanceOf(InterruptedException.class, cancelled.get());
    release.countDown();
    assertEquals("{\"kept\":true}", first.get(5, TimeUnit.SECONDS).metadata());
    assertEquals("{\"kept\":true}", cache.resolve(ISSUER, counting("{}")).metadata());
    assertEquals(1, loads.get());
  }

  @Test
  void anInterruptedLoaderHandsTheLoadToAWaitingCaller() throws Exception {
    CountDownLatch never = new CountDownLatch(1);
    AtomicReference<Throwable> leaderFailure = new AtomicReference<>();
    Thread leader =
        Thread.ofPlatform()
            .start(() -> {
              try {
                cache.resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      never.await();
                      return "{\"never\":true}";
                    });
              } catch (Exception e) {
                leaderFailure.set(e);
              }
            });
    awaitBlocked(leader);
    CompletableFuture<DiscoveryEntry> second = new CompletableFuture<>();
    Thread follower =
        Thread.ofPlatform()
            .start(() -> {
              try {
                second.complete(cache.resolve(ISSUER, counting("{\"retried\":true}")));
              } catch (Exception e) {
                second.completeExceptionally(e);
              }
            });
    awaitBlocked(follower);
    leader.interrupt();
    leader.join(5000);
    assertInstanceOf(InterruptedException.class, leaderFailure.get());
    assertEquals("{\"retried\":true}", second.get(5, TimeUnit.SECONDS).metadata());
    assertEquals(2, loads.get());
  }

  @Test
  void errorsFromALoadReachEveryCaller() {
    assertThrows(
        AssertionError.class,
        () ->
            cache.resolve(
                ISSUER,
                () -> {
                  throw new AssertionError("broken");
                }));
  }

  @Test
  void entriesExpireAfterTheirLifetime() throws Exception {
    MemoryDiscoveryCache short_ =
        MemoryDiscoveryCache.builder().clock(clock).ttl(Duration.ofSeconds(10)).build();
    short_.resolve(ISSUER, counting("{}"));
    clock.advance(Duration.ofSeconds(9));
    short_.resolve(ISSUER, counting("{}"));
    assertEquals(1, loads.get());
    clock.advance(Duration.ofSeconds(1));
    short_.resolve(ISSUER, counting("{}"));
    assertEquals(2, loads.get());
  }

  @Test
  void neverExpireKeepsEntries() throws Exception {
    MemoryDiscoveryCache forever =
        MemoryDiscoveryCache.builder().clock(clock).neverExpire().build();
    assertEquals(Instant.MAX, forever.resolve(ISSUER, counting("{}")).expiresAt());
    clock.advance(Duration.ofDays(3650));
    forever.resolve(ISSUER, counting("{}"));
    assertEquals(1, loads.get());
    MemoryDiscoveryCache huge =
        MemoryDiscoveryCache.builder().clock(clock).ttl(Duration.ofSeconds(Long.MAX_VALUE)).build();
    assertEquals(Instant.MAX, huge.resolve(ISSUER, counting("{}")).expiresAt());
  }

  @Test
  void evictsExpiredThenLeastRecentlyUsed() throws Exception {
    MemoryDiscoveryCache small =
        MemoryDiscoveryCache.builder()
            .clock(clock)
            .maxEntries(2)
            .ttl(Duration.ofSeconds(10))
            .build();
    small.resolve("https://a", counting("a"));
    small.resolve("https://b", counting("b"));
    small.resolve("https://a", counting("x"));
    small.resolve("https://c", counting("c"));
    assertEquals(3, loads.get());
    assertEquals("a", small.resolve("https://a", counting("x")).metadata());
    assertEquals("b2", small.resolve("https://b", counting("b2")).metadata());
    assertEquals(4, loads.get());
    clock.advance(Duration.ofSeconds(5));
    small.resolve("https://d", counting("d"));
    clock.advance(Duration.ofSeconds(6));
    small.resolve("https://e", counting("e"));
    assertEquals("d", small.resolve("https://d", counting("x")).metadata());
    assertEquals(6, loads.get());
  }

  @Test
  void deleteAndClearForceALoad() throws Exception {
    cache.resolve(ISSUER, counting("{}"));
    cache.delete(ISSUER + "//");
    cache.resolve(ISSUER, counting("{}"));
    cache.clear();
    cache.resolve(ISSUER, counting("{}"));
    assertEquals(3, loads.get());
  }

  @Test
  void refusesNonPositiveSettings() {
    assertThrows(
        IllegalArgumentException.class, () -> MemoryDiscoveryCache.builder().ttl(Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> MemoryDiscoveryCache.builder().ttl(Duration.ofSeconds(-1)));
    assertThrows(
        IllegalArgumentException.class, () -> MemoryDiscoveryCache.builder().maxEntries(0));
    assertTrue(MemoryDiscoveryCache.create() != null);
  }
}
