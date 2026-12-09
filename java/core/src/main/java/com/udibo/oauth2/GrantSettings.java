package com.udibo.oauth2;

import java.time.Clock;
import java.util.Objects;

/**
 * The settings every grant shares: whether it issues refresh tokens, and its clock.
 *
 * @param allowRefreshToken whether tokens with a user are issued a refresh token
 * @param clock the time source for expiry checks and family anchors
 */
public record GrantSettings(boolean allowRefreshToken, Clock clock) {
  /** Checks the clock. */
  public GrantSettings {
    Objects.requireNonNull(clock, "clock");
  }

  /**
   * Settings on the system clock.
   *
   * @param allowRefreshToken whether tokens with a user are issued a refresh token
   * @return the settings
   */
  public static GrantSettings of(boolean allowRefreshToken) {
    return new GrantSettings(allowRefreshToken, Clock.systemUTC());
  }
}
