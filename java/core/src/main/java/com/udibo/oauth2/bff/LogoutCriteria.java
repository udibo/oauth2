package com.udibo.oauth2.bff;

import org.jspecify.annotations.Nullable;

/**
 * Which sessions a validated logout token targets.
 *
 * @param sub the subject: every session of {@code sub} when {@code sid} is {@code null}
 * @param sid the OP session id: only sessions with this {@code sid} when given
 */
public record LogoutCriteria(@Nullable String sub, @Nullable String sid) {}
