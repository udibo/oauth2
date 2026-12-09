package com.udibo.oauth2.identity;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * One account's lockout state as a {@link LockoutStore} keeps it.
 *
 * @param failures consecutive attempts counted in the current window
 * @param lockedUntil when the lock ends, or {@code null} when the account was not locked
 */
public record LockoutRecord(int failures, @Nullable Instant lockedUntil) {
  /**
   * A record without a lock.
   *
   * @param failures consecutive attempts counted
   * @return the record
   */
  public static LockoutRecord unlocked(int failures) {
    return new LockoutRecord(failures, null);
  }
}
