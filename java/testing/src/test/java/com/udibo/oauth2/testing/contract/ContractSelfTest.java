package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.DiscoveryCache;
import com.udibo.oauth2.DiscoveryEntry;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/** The suite fails caches that break the contract, so a passing run means something. */
class ContractSelfTest {
  /** Loads on every call and never coalesces, yet claims to. */
  private static final class Uncached implements DiscoveryCacheContract {
    @Override
    public DiscoveryCache newCache() {
      return (issuer, load) -> new DiscoveryEntry(load.load(), Instant.MAX);
    }
  }

  /** Answers a failed load with an empty document instead of the failure. */
  private static final class Swallowing implements DiscoveryCacheContract {
    @Override
    public DiscoveryCache newCache() {
      return (issuer, load) -> {
        try {
          return new DiscoveryEntry(load.load(), Instant.MAX);
        } catch (Exception e) {
          return new DiscoveryEntry("{}", Instant.MAX);
        }
      };
    }
  }

  @Test
  void failsACacheThatLoadsEveryTime() {
    Uncached suite = new Uncached();
    assertThrows(AssertionError.class, suite::servesFreshEntryWithoutLoading);
    assertThrows(AssertionError.class, suite::givesOverlappingCallerLoadsMetadata);
    assertThrows(AssertionError.class, suite::cancellingFollowerPreservesLoad);
  }

  @Test
  void failsACacheThatHidesFailures() {
    Swallowing suite = new Swallowing();
    assertThrows(AssertionError.class, suite::doesNotKeepFailedLoad);
    assertThrows(AssertionError.class, suite::givesOverlappingCallerFailedLoads);
  }

  @Test
  void awaitParkedReturnsForFinishedAndBusyCallers() throws Exception {
    Races.Caller<String> done = Races.start(() -> "done");
    done.result().get();
    Races.awaitParked(done);
    java.util.concurrent.atomic.AtomicBoolean stop =
        new java.util.concurrent.atomic.AtomicBoolean();
    Races.Caller<Boolean> busy =
        Races.start(() -> {
          while (!stop.get()) {
            Thread.onSpinWait();
          }
          return true;
        });
    Races.awaitParked(busy);
    stop.set(true);
    org.junit.jupiter.api.Assertions.assertTrue(busy.result().get());
  }
}
