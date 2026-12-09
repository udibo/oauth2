package com.udibo.oauth2;

/** Size budgets for signed tokens. */
final class TokenBudget {
  private TokenBudget() {}

  /** Refuses a non-positive budget. */
  static int check(int value, String name) {
    if (value <= 0) {
      throw new IllegalArgumentException(name + " must be a positive number of bytes");
    }
    return value;
  }

  /**
   * Refuses {@code token} with {@code server_error} when it is longer than {@code budget} bytes;
   * {@code budget} 0 is no limit.
   */
  static void assertWithin(
      String token,
      int budget,
      SigningAlgorithm alg,
      String kind,
      String clientId,
      String option,
      String advice) {
    if (budget == 0 || token.length() <= budget) {
      return;
    }
    throw OAuth2Exception.of(
        ErrorCode.Standard.SERVER_ERROR,
        "the "
            + alg
            + " "
            + kind
            + " for client "
            + clientId
            + " is "
            + token.length()
            + " bytes, over the "
            + budget
            + "-byte "
            + option
            + " budget: release fewer claims, sign with a smaller algorithm, or "
            + advice);
  }
}
