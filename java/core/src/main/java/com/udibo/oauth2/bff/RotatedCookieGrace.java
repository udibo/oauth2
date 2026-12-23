package com.udibo.oauth2.bff;

import java.time.Duration;
import java.util.Objects;

/**
 * How long the BFF remembers the cookie a refresh replaced, so a request that raced the rotation
 * with the old cookie uses the new session instead of refreshing again.
 *
 * @param ttl how long a replaced cookie is remembered; 10 seconds by default
 * @param maxEntries the most replaced cookies remembered; 1000 by default
 */
public record RotatedCookieGrace(Duration ttl, int maxEntries) {
  /** 10 seconds and 1000 entries. */
  public static final RotatedCookieGrace DEFAULTS =
      new RotatedCookieGrace(Duration.ofSeconds(10), 1000);

  /** Checks the ttl is present. */
  public RotatedCookieGrace {
    Objects.requireNonNull(ttl, "ttl");
  }
}
