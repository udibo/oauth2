package com.udibo.oauth2.identity;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;

/** Time arithmetic that saturates instead of overflowing. */
final class Instants {
  private Instants() {}

  /**
   * Answers {@code now + duration}, or {@link Instant#MAX} when that is past the largest instant,
   * so a duration at the largest {@link Duration} allows never overflows the clock.
   *
   * @param now the start
   * @param duration the length, not negative
   * @return the end, saturated at {@link Instant#MAX}
   */
  static Instant plus(Instant now, Duration duration) {
    try {
      return now.plus(duration);
    } catch (DateTimeException | ArithmeticException e) {
      return Instant.MAX;
    }
  }
}
