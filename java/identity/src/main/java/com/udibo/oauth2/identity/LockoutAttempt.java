package com.udibo.oauth2.identity;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * What {@link AccountLockout#reserveAttempt} answers.
 *
 * @param failures consecutive attempts after this one
 * @param locked whether the account is now locked
 * @param justLocked whether this attempt crossed the threshold and created the lock
 * @param lockedUntil when the lock ends, or {@code null} when not locked
 */
public record LockoutAttempt(
    int failures, boolean locked, boolean justLocked, @Nullable Instant lockedUntil) {
  static LockoutAttempt unlocked(int failures) {
    return new LockoutAttempt(failures, false, false, null);
  }
}
