package com.udibo.oauth2.testing.contract;

import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;

/** Runs race-case callers on virtual threads and waits for them to block. */
final class Races {
  private static final long PARK_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(2);

  private static final Set<Thread.State> PARKED =
      EnumSet.of(Thread.State.WAITING, Thread.State.TIMED_WAITING, Thread.State.BLOCKED);

  private Races() {}

  /** A caller running on its own virtual thread. */
  record Caller<T extends @Nullable Object>(Thread thread, CompletableFuture<T> result) {}

  static <T extends @Nullable Object> Caller<T> start(Callable<T> call) {
    CompletableFuture<T> result = new CompletableFuture<>();
    Thread thread =
        Thread.ofVirtual()
            .start(() -> {
              try {
                result.complete(call.call());
              } catch (Throwable t) {
                result.completeExceptionally(t);
              }
            });
    return new Caller<>(thread, result);
  }

  /**
   * Waits until the caller's thread parks, which is how a caller that joins a shared load or a lock
   * looks from outside. A store that waits on the network without parking gets two seconds.
   */
  static void awaitParked(Caller<?> caller) throws InterruptedException {
    long until = System.nanoTime() + PARK_TIMEOUT_NANOS;
    while (System.nanoTime() < until && !caller.result().isDone()) {
      if (PARKED.contains(caller.thread().getState())) {
        Thread.sleep(10);
        return;
      }
      Thread.sleep(5);
    }
  }
}
