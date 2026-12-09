package com.udibo.oauth2.identity;

import java.util.concurrent.Semaphore;

/** A limit on concurrent hash checks; a check past it is not run. */
final class VerifySlots {
  private final int limit;
  private final Semaphore permits;

  VerifySlots(int limit) {
    if (limit < 1) {
      throw new IllegalArgumentException("the concurrency limit must be at least 1");
    }
    this.limit = limit;
    this.permits = new Semaphore(limit);
  }

  int limit() {
    return limit;
  }

  /** Takes a slot, or throws when every slot is in use. Release it with {@link #release()}. */
  void take(String id) throws PasswordNotCheckedException {
    if (!permits.tryAcquire()) {
      throw new PasswordNotCheckedException(
          id + " verifier is at its limit of " + limit + " concurrent checks");
    }
  }

  void release() {
    permits.release();
  }
}
