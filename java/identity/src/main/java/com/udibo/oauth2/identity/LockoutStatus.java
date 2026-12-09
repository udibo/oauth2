package com.udibo.oauth2.identity;

import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * What {@link AccountLockout#status} answers.
 *
 * @param locked whether an unexpired lock is active
 * @param failures consecutive attempts recorded so far
 * @param lockedUntil when the active lock ends, or {@code null} when not locked
 */
public record LockoutStatus(boolean locked, int failures, @Nullable Instant lockedUntil) {}
