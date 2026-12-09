package com.udibo.oauth2.identity;

/**
 * The HMAC hash a TOTP credential uses. {@link #SHA_1} is the RFC default and what authenticator
 * apps universally support; prefer it unless you control the client. Some authenticators ignore the
 * {@code algorithm} URI parameter and always use SHA-1, so another choice can produce codes that
 * never match.
 */
public enum TotpAlgorithm {
  /** HMAC-SHA-1, the default. */
  SHA_1("SHA-1", "HmacSHA1"),
  /** HMAC-SHA-256. */
  SHA_256("SHA-256", "HmacSHA256"),
  /** HMAC-SHA-512. */
  SHA_512("SHA-512", "HmacSHA512");

  private final String value;
  private final String macName;

  TotpAlgorithm(String value, String macName) {
    this.value = value;
    this.macName = macName;
  }

  /**
   * The name TypeScript and the vectors use, such as {@code SHA-1}.
   *
   * @return the name
   */
  public String value() {
    return value;
  }

  /**
   * The JCA {@code Mac} algorithm name.
   *
   * @return the name
   */
  String macName() {
    return macName;
  }

  /**
   * The form the {@code otpauth://} URI carries, such as {@code SHA1}.
   *
   * @return the URI form
   */
  public String uriValue() {
    return value.replace("-", "");
  }

  /**
   * Looks up an algorithm by {@link #value()}.
   *
   * @param value the name, such as {@code SHA-256}
   * @return the algorithm
   * @throws IllegalArgumentException for an unknown name
   */
  public static TotpAlgorithm fromValue(String value) {
    for (TotpAlgorithm algorithm : values()) {
      if (algorithm.value.equals(value)) {
        return algorithm;
      }
    }
    throw new IllegalArgumentException("unknown TOTP algorithm: " + value);
  }
}
