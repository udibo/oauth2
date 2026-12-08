package com.udibo.oauth2;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.jspecify.annotations.Nullable;

/**
 * When a credential has expired: one rule for every site that checks expiry ({@code
 * spec/expiry.yaml}).
 *
 * {@snippet :
 * boolean expired = Expiry.isStoredExpired(token.expiresAt(), clock.instant(), Duration.ZERO);
 * }
 */
public final class Expiry {
  private Expiry() {}

  /**
   * Whole seconds since the Unix epoch, as JWT {@code iat}, {@code exp} and {@code nbf} claims use.
   *
   * @param clock the clock to read
   * @return the current time in whole seconds
   */
  public static long epochSeconds(Clock clock) {
    return Math.floorDiv(clock.millis(), 1000L);
  }

  /**
   * Whether a JWT has expired by its {@code exp} claim (rules jwt-exp-whole-seconds and
   * jwt-exp-required): when {@code floor(now in ms / 1000) >= exp + skew}. A fractional {@code exp}
   * is never rounded. A claim that is {@code null}, not a number, or not finite has expired.
   *
   * @param exp the claim: absent, {@code null}, or the JSON value read (a {@link Number} when it is
   *     a number)
   * @param required whether the reader needs {@code exp}; an access token or ID token does
   * @param now the current time
   * @param skew the reader's clock skew, in whole seconds
   * @return whether the token has expired
   */
  public static boolean isJwtExpired(
      Presence<?> exp, boolean required, Instant now, Duration skew) {
    return switch (exp) {
      case Presence.Absent<?> absent -> required;
      case Presence.Null<?> none -> true;
      case Presence.Value<?> value -> {
        BigDecimal limit = numeric(value.value());
        yield limit == null
            || BigDecimal.valueOf(Math.floorDiv(now.toEpochMilli(), 1000L))
                    .compareTo(limit.add(BigDecimal.valueOf(skew.toSeconds())))
                >= 0;
      }
    };
  }

  /**
   * Whether a stored expiry time has passed (rule stored-expiry-inclusive): when {@code now >=
   * expiresAt + skew}, in whole milliseconds. A credential with no expiry never expires by time; an
   * expiry outside the millisecond range is treated as passed.
   *
   * @param expiresAt the stored expiry, or {@code null} for none
   * @param now the current time
   * @param skew the clock skew to allow
   * @return whether it has expired
   */
  public static boolean isStoredExpired(@Nullable Instant expiresAt, Instant now, Duration skew) {
    if (expiresAt == null) {
      return false;
    }
    try {
      return now.toEpochMilli() >= Math.addExact(expiresAt.toEpochMilli(), skew.toMillis());
    } catch (ArithmeticException e) {
      return true;
    }
  }

  private static @Nullable BigDecimal numeric(Object value) {
    return switch (value) {
      case BigDecimal decimal -> decimal;
      case BigInteger integer -> new BigDecimal(integer);
      case Long n -> BigDecimal.valueOf(n);
      case Integer n -> BigDecimal.valueOf(n);
      case Short n -> BigDecimal.valueOf(n);
      case Byte n -> BigDecimal.valueOf(n);
      case Double n -> Double.isFinite(n) ? new BigDecimal(n) : null;
      case Float n -> Float.isFinite(n) ? new BigDecimal(n) : null;
      default -> null;
    };
  }
}
