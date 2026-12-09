package com.udibo.oauth2.identity;

/**
 * The outcome of {@link Totp#verify}.
 *
 * @param valid whether the code matched a step inside the window
 * @param matchedStep the time-step counter the code matched, or -1 when it did not. Persist the
 *     highest accepted step per user and refuse codes whose step is not greater: that makes each
 *     code single-use
 */
public record TotpVerification(boolean valid, long matchedStep) {
  private static final TotpVerification INVALID = new TotpVerification(false, -1);

  /**
   * Checks that a valid result has a step and an invalid one has none.
   *
   * @param valid whether the code matched
   * @param matchedStep the matched step, or -1
   */
  public TotpVerification {
    if (valid ? matchedStep < 0 : matchedStep != -1) {
      throw new IllegalArgumentException(
          valid ? "a valid result needs a step" : "an invalid result has step -1");
    }
  }

  /**
   * The answer for a code that matched no step.
   *
   * @return the invalid result
   */
  public static TotpVerification invalid() {
    return INVALID;
  }

  /**
   * The answer for a code that matched a step.
   *
   * @param step the matched step
   * @return the valid result
   */
  public static TotpVerification matched(long step) {
    return new TotpVerification(true, step);
  }
}
