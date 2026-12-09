package com.udibo.oauth2.identity;

import java.util.Objects;

/**
 * The shape of a TOTP credential: code length, time-step length and HMAC hash.
 *
 * @param digits code length; positive
 * @param periodSeconds time-step length in seconds; positive
 * @param algorithm the HMAC hash
 */
public record TotpParams(int digits, int periodSeconds, TotpAlgorithm algorithm) {
  /** Six digits, 30-second steps and SHA-1: what authenticator apps expect. */
  public static final TotpParams DEFAULTS = new TotpParams(6, 30, TotpAlgorithm.SHA_1);

  /**
   * Checks the fields, so a miswired configuration fails loudly instead of refusing every code.
   *
   * @param digits code length; positive
   * @param periodSeconds time-step length in seconds; positive
   * @param algorithm the HMAC hash
   */
  public TotpParams {
    if (digits <= 0) {
      throw new IllegalArgumentException("totp digits must be a positive integer");
    }
    if (periodSeconds <= 0) {
      throw new IllegalArgumentException("totp period must be a positive integer");
    }
    Objects.requireNonNull(algorithm, "algorithm");
  }
}
