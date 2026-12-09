package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * One live session as a "where you're signed in" screen renders it: a display row, never the
 * session's secret, hash or token material. Marking the current session is the caller's job:
 * compare {@link #id()} with the id of the session behind the request.
 *
 * <p>Keep the optional client fields coarse. {@code userAgent} is the raw header for the UI to turn
 * into a device label; {@code location} is a human-readable place resolved from the IP at creation,
 * never the raw address.
 *
 * @param id a stable, non-secret session id: the revoke target, never the cookie value or its hash
 * @param createdAt when the session was created
 * @param lastSeenAt last activity; bump it on a throttle, not on every request
 * @param userAgent the raw user-agent header, or {@code null}
 * @param location a coarse place such as {@code San Francisco, US}, or {@code null}
 */
public record SessionSummary(
    String id,
    Instant createdAt,
    Instant lastSeenAt,
    @Nullable String userAgent,
    @Nullable String location) {
  /**
   * Checks the required fields.
   *
   * @param id a stable, non-secret session id
   * @param createdAt when the session was created
   * @param lastSeenAt last activity
   * @param userAgent the raw user-agent header, or {@code null}
   * @param location a coarse place, or {@code null}
   */
  public SessionSummary {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(createdAt, "createdAt");
    Objects.requireNonNull(lastSeenAt, "lastSeenAt");
  }

  /**
   * A row without the optional client fields.
   *
   * @param id a stable, non-secret session id
   * @param createdAt when the session was created
   * @param lastSeenAt last activity
   */
  public SessionSummary(String id, Instant createdAt, Instant lastSeenAt) {
    this(id, createdAt, lastSeenAt, null, null);
  }
}
