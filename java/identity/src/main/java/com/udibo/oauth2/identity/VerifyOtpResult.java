package com.udibo.oauth2.identity;

/**
 * The outcome of {@link EmailOtpService#verify}. {@link #INVALID} covers both a wrong code and no
 * active code, on purpose. {@link #LOCKED} is reported on the attempt that spends the budget and on
 * any concurrent attempt past it; afterwards the code is gone and further tries are {@link
 * #INVALID}.
 */
public enum VerifyOtpResult {
  /** The code matched and was consumed. */
  SUCCESS("success"),
  /** The code is wrong, or the pair has no active code. */
  INVALID("invalid"),
  /** The active code has expired. */
  EXPIRED("expired"),
  /** The attempt budget is spent and the code is gone. */
  LOCKED("locked");

  private final String value;

  VerifyOtpResult(String value) {
    this.value = value;
  }

  /**
   * The wire form, as TypeScript's {@code status}.
   *
   * @return the value
   */
  public String value() {
    return value;
  }
}
