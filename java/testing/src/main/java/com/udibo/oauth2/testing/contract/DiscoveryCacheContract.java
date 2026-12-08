package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.DiscoveryCache;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code discovery-cache} contract suite ({@code conformance/contracts/discovery-cache.yaml}).
 * Implement it in a test class and return a fresh, empty cache from {@link #newCache()}.
 *
 * <p>For example, a test class {@code RedisDiscoveryCacheTest implements DiscoveryCacheContract}
 * whose {@code newCache()} returns a cache over a freshly flushed Redis database inherits one test
 * per case.
 *
 * <p>A cache that does not coalesce loads overrides {@link #coalescesLoads()} to return {@code
 * false}: the overlap cases are then skipped.
 */
public interface DiscoveryCacheContract {
  /** The issuer the suite resolves. */
  String ISSUER = "https://issuer.contract.test";

  /**
   * A fresh, empty cache for one test.
   *
   * @return the cache under test
   * @throws Exception when the cache cannot be built
   */
  DiscoveryCache newCache() throws Exception;

  /**
   * Whether overlapping callers for one issuer share a single load. {@code true} by default.
   *
   * @return whether the cache coalesces loads
   */
  default boolean coalescesLoads() {
    return true;
  }

  /**
   * Serves a fresh entry without loading again.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Serves a fresh entry without loading again"
          + " [contract:discovery-cache/serves-fresh-entry-without-loading]")
  default void servesFreshEntryWithoutLoading() throws Exception {
    DiscoveryCache cache = newCache();
    AtomicInteger loads = new AtomicInteger();
    assertEquals(
        "{\"n\":1}",
        cache
            .resolve(
                ISSUER,
                () -> {
                  loads.incrementAndGet();
                  return "{\"n\":1}";
                })
            .metadata());
    assertEquals(
        "{\"n\":1}",
        cache
            .resolve(
                ISSUER,
                () -> {
                  loads.incrementAndGet();
                  return "{\"n\":2}";
                })
            .metadata());
    assertEquals(1, loads.get());
  }

  /**
   * Does not keep a failed load.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Does not keep a failed load, so the next call loads again"
          + " [contract:discovery-cache/does-not-keep-failed-load]")
  default void doesNotKeepFailedLoad() throws Exception {
    DiscoveryCache cache = newCache();
    IllegalStateException failure = new IllegalStateException("issuer unavailable");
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
    assertEquals("{}", cache.resolve(ISSUER, () -> "{}").metadata());
  }

  /**
   * Gives an overlapping caller the shared load's metadata.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Gives a caller that overlaps a load that load's metadata, with one load"
          + " [contract:discovery-cache/gives-overlapping-caller-loads-metadata]")
  default void givesOverlappingCallerLoadsMetadata() throws Exception {
    assumeTrue(coalescesLoads(), "the cache does not coalesce loads");
    DiscoveryCache cache = newCache();
    AtomicInteger loads = new AtomicInteger();
    CountDownLatch release = new CountDownLatch(1);
    Races.Caller<String> first =
        Races.start(() ->
            cache
                .resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      release.await();
                      return "{\"from\":\"first\"}";
                    })
                .metadata());
    Races.awaitParked(first);
    Races.Caller<String> second =
        Races.start(() ->
            cache
                .resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      return "{\"from\":\"second\"}";
                    })
                .metadata());
    Races.awaitParked(second);
    release.countDown();
    assertEquals("{\"from\":\"first\"}", first.result().get(10, TimeUnit.SECONDS));
    assertEquals("{\"from\":\"first\"}", second.result().get(10, TimeUnit.SECONDS));
    assertEquals(1, loads.get());
  }

  /**
   * Gives an overlapping caller the shared load's error, then loads again.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Gives a caller that overlaps a failed load that load's error, and loads again later"
          + " [contract:discovery-cache/gives-overlapping-caller-failed-loads]")
  default void givesOverlappingCallerFailedLoads() throws Exception {
    assumeTrue(coalescesLoads(), "the cache does not coalesce loads");
    DiscoveryCache cache = newCache();
    AtomicInteger loads = new AtomicInteger();
    CountDownLatch release = new CountDownLatch(1);
    IllegalStateException failure = new IllegalStateException("issuer unavailable");
    Races.Caller<String> first =
        Races.start(() ->
            cache
                .resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      release.await();
                      throw failure;
                    })
                .metadata());
    Races.awaitParked(first);
    Races.Caller<String> second =
        Races.start(() ->
            cache
                .resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      return "{}";
                    })
                .metadata());
    Races.awaitParked(second);
    release.countDown();
    assertSame(failure, cause(first));
    assertSame(failure, cause(second));
    assertEquals(1, loads.get());
    assertEquals("{}", cache.resolve(ISSUER, () -> "{}").metadata());
  }

  /**
   * Keeps the shared load when a caller that joined it stops waiting.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Keeps the shared load for its first caller when a caller that joined it stops waiting"
          + " [contract:discovery-cache/cancelling-follower-preserves-load]")
  default void cancellingFollowerPreservesLoad() throws Exception {
    assumeTrue(coalescesLoads(), "the cache does not coalesce loads");
    DiscoveryCache cache = newCache();
    AtomicInteger loads = new AtomicInteger();
    CountDownLatch release = new CountDownLatch(1);
    Races.Caller<String> first =
        Races.start(() ->
            cache
                .resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      release.await();
                      return "{\"kept\":true}";
                    })
                .metadata());
    Races.awaitParked(first);
    Races.Caller<String> follower =
        Races.start(() ->
            cache
                .resolve(
                    ISSUER,
                    () -> {
                      loads.incrementAndGet();
                      return "{\"follower\":true}";
                    })
                .metadata());
    Races.awaitParked(follower);
    follower.thread().interrupt();
    assertInstanceOf(InterruptedException.class, cause(follower));
    release.countDown();
    assertEquals("{\"kept\":true}", first.result().get(10, TimeUnit.SECONDS));
    assertEquals(
        "{\"kept\":true}",
        cache
            .resolve(
                ISSUER,
                () -> {
                  loads.incrementAndGet();
                  return "{\"later\":true}";
                })
            .metadata());
    assertEquals(1, loads.get());
  }

  /** Documents what a cache without coalesced loads leaves unchecked; always skipped. */
  @Test
  @Disabled("Documents caches that do not coalesce loads (coalescesLoads() false)")
  @DisplayName(
      "Loads are not coalesced: overlapping callers each load (coalescesLoads false)"
          + " [contract:discovery-cache/loads-not-coalesced-overlapping-callers]")
  default void loadsNotCoalescedOverlappingCallers() {}

  private static @Nullable Throwable cause(Races.Caller<?> caller) throws InterruptedException {
    try {
      caller.result().get(10, TimeUnit.SECONDS);
    } catch (ExecutionException e) {
      return e.getCause();
    } catch (java.util.concurrent.TimeoutException e) {
      throw new AssertionError("the caller did not finish", e);
    }
    throw new AssertionError("the caller did not fail");
  }
}
