package com.udibo.oauth2.bff;

import java.time.Duration;
import java.util.Objects;

/** How long the browser keeps the session cookie. */
public sealed interface CookieMaxAge {
  /**
   * A browser-session cookie, with no {@code Max-Age}: it ends when the browser does.
   *
   * @return the setting
   */
  static CookieMaxAge session() {
    return Session.INSTANCE;
  }

  /**
   * A cookie with this {@code Max-Age}.
   *
   * @param maxAge the lifetime, longer than zero and at most 400 days
   * @return the setting
   */
  static CookieMaxAge of(Duration maxAge) {
    return new Fixed(maxAge);
  }

  /** A browser-session cookie. */
  enum Session implements CookieMaxAge {
    /** The one value. */
    INSTANCE
  }

  /**
   * A cookie with a {@code Max-Age}.
   *
   * @param maxAge the lifetime
   */
  record Fixed(Duration maxAge) implements CookieMaxAge {
    /** Checks the lifetime is not null. */
    public Fixed {
      Objects.requireNonNull(maxAge, "maxAge");
    }
  }
}
