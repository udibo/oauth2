package com.udibo.oauth2.testing.contract;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;

/** A barrier the suites arm to hold one store call between its claim and its insert. */
final class HoldPoint
    implements TokenRotationBarriers, CodeExchangeBarriers, DeviceCodeExchangeBarriers {
  /**
   * One armed hold: completes {@code reached} when a call arrives, then waits on {@code release}.
   */
  record Hold(
      CompletableFuture<@Nullable Void> reached, CompletableFuture<@Nullable Void> release) {
    void open() {
      release.complete(null);
    }

    void fail(Exception failure) {
      release.completeExceptionally(failure);
    }
  }

  private final AtomicReference<@Nullable Hold> armed = new AtomicReference<>();

  Hold arm() {
    Hold hold = new Hold(new CompletableFuture<>(), new CompletableFuture<>());
    armed.set(hold);
    return hold;
  }

  @Override
  public void afterClaim() throws Exception {
    Hold hold = armed.getAndSet(null);
    if (hold == null) {
      return;
    }
    hold.reached().complete(null);
    try {
      hold.release().get(30, TimeUnit.SECONDS);
    } catch (ExecutionException e) {
      Throwable cause = e.getCause();
      throw cause instanceof Exception exception ? exception : e;
    }
  }

  /** Asserts the call reached the hold before it settled. */
  static void untilHeld(Hold hold, CompletableFuture<?> call, String unheld) throws Exception {
    try {
      CompletableFuture.anyOf(hold.reached(), call).get(10, TimeUnit.SECONDS);
    } catch (ExecutionException e) {
      // The call failed before reaching the hold; reported below.
    }
    if (!hold.reached().isDone()) {
      throw new AssertionError(unheld);
    }
  }

  /** Waits up to {@code wait} for {@code call} to settle, and says whether it did. */
  static boolean settledWithin(CompletableFuture<?> call, Duration wait)
      throws InterruptedException {
    try {
      call.get(wait.toMillis(), TimeUnit.MILLISECONDS);
      return true;
    } catch (ExecutionException e) {
      return true;
    } catch (TimeoutException e) {
      return false;
    }
  }

  /** The call's result, or the exception it threw. */
  static <T extends @Nullable Object> Outcome<T> settle(CompletableFuture<T> call)
      throws Exception {
    try {
      return new Outcome<>(call.get(30, TimeUnit.SECONDS), null);
    } catch (ExecutionException e) {
      return new Outcome<>(null, e.getCause());
    }
  }

  /** A settled call: a value, or a failure. */
  record Outcome<T extends @Nullable Object>(@Nullable T value, @Nullable Throwable failure) {
    boolean failed() {
      return failure != null;
    }
  }
}
